# D12证据目录的有界只追加写入、封存与回读；文件存在或摘要相符都不能自行证明执行已停止。
"""D12 bounded, append-only evidence; independent of the frozen D4 profile."""
from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat

MAX_FILES = 8192
MAX_BYTES = 256 * 1024 * 1024
MAX_MEMBER_BYTES = 16 * 1024 * 1024
SCHEMA = "d12-evidence-manifest/v1"


# 封存时间带UTC时区，不混同实际目标执行起止或单调耗时。
def utc():
    return datetime.now(timezone.utc).isoformat()


# 对真实字节求SHA256，文件标识和文件内容摘要不能混用。
def digest(raw):
    return hashlib.sha256(raw).hexdigest()


# 固定JSON表示、禁非有限数并加末尾LF，大小与SHA以实际编码字节计算。
def encoded(value):
    return (json.dumps(value, ensure_ascii=False, sort_keys=True, indent=2,
                       allow_nan=False) + "\n").encode("utf-8")


# 失败立即拒绝后续封包／索引，不用缺省空集合把坏原件补齐。
def require(value, code):
    if not value:
        raise ValueError(code)


# 仅接规范POSIX相对路径，拒绝盘符、反斜杠、NUL及父级跳转。
def relative(value):
    require(type(value) is str and value and "\\" not in value and ":" not in value
            and "\x00" not in value, "EVIDENCE_RELATIVE_PATH_REQUIRED")
    path = PurePosixPath(value)
    require(not path.is_absolute() and value == path.as_posix()
            and all(part not in {"", ".", ".."} for part in path.parts), "EVIDENCE_PATH_ESCAPE")
    return path


# ID从规范包内路径派生，不能把这个ID当内容SHA或全局跨Run唯一原件。
def file_identity(name):
    relative(name)
    return "file-" + digest(name.encode("utf-8"))[:24]


# 角色只是固定路径形状的分类，不据此判定原文真假、证据充分性或秘密安全。
def file_role(name):
    if name in {"report.md", "parent-partial-report.md"}:
        return "report"
    if name in {"result.json", "parent-partial-result.json"}:
        return "result"
    if name.startswith("input/"):
        return "input"
    if name.endswith(("response.raw", "response-unconfirmed-snapshot.raw")):
        return "source_original"
    if name.endswith("request.json"):
        return "source_request"
    if "/advisories/" in name:
        return "derived_advisory"
    return "execution_evidence"


# 路径、大小、原字节SHA及角色一起登记，后续回读必须逐项一致。
def file_entry(name, raw):
    return {"id": file_identity(name), "path": name, "size": len(raw),
            "sha256": digest(raw), "role": file_role(name)}


# 逐级lstat拒绝链接／重解析点，文件需单硬链接且有大小上限；读后再核长度。
def ordinary(path, maximum=MAX_MEMBER_BYTES):
    path = Path(path).absolute()
    for item in (path, *path.parents):
        info = item.lstat()
        require(not stat.S_ISLNK(info.st_mode)
                and not getattr(info, "st_file_attributes", 0) & 1024, "EVIDENCE_LINK_DENIED")
    info = path.stat()
    require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1
            and info.st_size <= maximum, "EVIDENCE_REGULAR_BOUNDED_FILE_REQUIRED")
    data = path.read_bytes()
    require(len(data) == info.st_size, "EVIDENCE_CHANGED_DURING_READ")
    return data


# 枚举实际完整文件集并累计总字节；reserve参数为即将追加文件预留同一总预算。
def scan(folder, *, reserve_files=0, reserve_bytes=0):
    folder = Path(folder)
    files, size = [], 0
    for path in sorted(folder.rglob("*")):
        info = path.lstat()
        require(not stat.S_ISLNK(info.st_mode)
                and not getattr(info, "st_file_attributes", 0) & 1024, "EVIDENCE_LINK_DENIED")
        if path.is_dir():
            continue
        raw = ordinary(path)
        name = path.relative_to(folder).as_posix()
        relative(name)
        size += len(raw)
        files.append(file_entry(name, raw))
        require(len(files) + reserve_files <= MAX_FILES and size + reserve_bytes <= MAX_BYTES,
                "EVIDENCE_BUDGET_EXHAUSTED")
    require(len(files) + reserve_files <= MAX_FILES and size + reserve_bytes <= MAX_BYTES,
            "EVIDENCE_BUDGET_EXHAUSTED")
    return files, size


# 写前检查预算与父目录，xb独占创建并fsync；任何已有证据不能覆盖。
def write_new(folder, name, raw):
    """No overwrites, no links, global count/bytes enforced before each derived file."""
    folder = Path(folder)
    path = folder.joinpath(*relative(name).parts)
    require(type(raw) is bytes and len(raw) <= MAX_MEMBER_BYTES, "EVIDENCE_MEMBER_LIMIT")
    scan(folder, reserve_files=1, reserve_bytes=len(raw))
    path.parent.mkdir(parents=True, exist_ok=True)
    for parent in (path.parent, *path.parent.parents):
        info = parent.lstat()
        require(not stat.S_ISLNK(info.st_mode)
                and not getattr(info, "st_file_attributes", 0) & 1024, "EVIDENCE_LINK_DENIED")
    with path.open("xb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    return path


# 规范编码后复用只追加写入，不另开可覆盖JSON路径。
def write_json(folder, name, value):
    return write_new(folder, name, encoded(value))


# operation_id先受限格式校验，再定位固定本地运行目录，不接受任意宿主路径。
def operation_folder(root, operation_id):
    require(type(operation_id) is str and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,127}", operation_id),
            "OPERATION_ID_INVALID")
    return Path(root).resolve() / "runtime/d12/executions" / operation_id


# 调用方先确认所有自有写者消失，才可写manifest并将同卷staging移为final。
# manifest不含自身，回执总文件／字节含自身；两种分母必须清楚区分。
def seal(root, manifest, staging):
    """Only call after every owned writer is actually gone; DB indexing follows this."""
    staging = Path(staging)
    expected = operation_folder(root, manifest["operation_id"])
    require(staging == expected / "staging" and not (expected / "final").exists(),
            "EVIDENCE_OPERATION_BINDING_INVALID")
    files, total = scan(staging)
    document = {"schema": SCHEMA, "operation_id": manifest["operation_id"],
                "run_id": manifest["run_id"], "generation": manifest["generation"],
                "sealed_at": utc(), "files": files, "payload_bytes": total,
                "definition": "files lists every payload file; manifest excludes itself"}
    raw = encoded(document)
    write_new(staging, "evidence-manifest.json", raw)
    require(scan(staging)[0] == sorted(files + [file_entry("evidence-manifest.json", raw)],
            key=lambda item: item["path"]), "EVIDENCE_SEAL_CHANGED")
    final = expected / "final"
    os.replace(staging, final)
    receipt = {"relative_root": final.relative_to(Path(root).resolve()).as_posix(),
               "manifest_sha256": digest(raw), "file_count": len(files) + 1,
               "total_bytes": total + len(raw), "files": files, "sealed": True}
    verify_evidence(root, manifest, receipt)
    return receipt


# 回执、manifest及实际全量目录三方核operation／Run／generation与文件集合，新增／缺失原件都拒绝。
def verify_evidence(root, manifest, receipt):
    expected = operation_folder(root, manifest["operation_id"]) / "final"
    require(receipt.get("sealed") is True and receipt.get("relative_root") ==
            expected.relative_to(Path(root).resolve()).as_posix(), "EVIDENCE_RECEIPT_BINDING_INVALID")
    raw = ordinary(expected / "evidence-manifest.json")
    require(digest(raw) == receipt.get("manifest_sha256"), "EVIDENCE_MANIFEST_DIGEST_CHANGED")
    document = json.loads(raw)
    require(document.get("schema") == SCHEMA and document.get("operation_id") == manifest["operation_id"]
            and document.get("run_id") == manifest["run_id"]
            and document.get("generation") == manifest["generation"], "EVIDENCE_IDENTITY_CHANGED")
    files, total = scan(expected)
    payload = [item for item in files if item["path"] != "evidence-manifest.json"]
    require(payload == document.get("files") == receipt.get("files")
            and total == receipt.get("total_bytes") and len(files) == receipt.get("file_count")
            and sum(item["size"] for item in payload) == document.get("payload_bytes"),
            "EVIDENCE_PAYLOAD_CHANGED")
    return document


# 根目录来自可信仓库项且必须是固定operation/final；再由manifest回核Run和准确文件索引。
# 不因浏览器传入同名路径或ID就读取文件，也不把staging当已提交证据。
def read_file(root, run_id, entry):
    """Revalidate a trusted repository entry; _evidence_root is supplied by repo.

    The root is not a user-selected path: it must name the operation's fixed
    final directory and its manifest must independently bind the requested Run.
    """
    require(type(entry) is dict, "EVIDENCE_FILE_ENTRY_REQUIRED")
    root = Path(root).resolve()
    ref = entry.get("_evidence_root", entry.get("evidence_root"))
    parts = relative(ref).parts
    require(len(parts) == 5 and parts[:3] == ("runtime", "d12", "executions") and parts[-1] == "final",
            "EVIDENCE_ROOT_NOT_FINAL_OPERATION")
    folder = operation_folder(root, parts[3]) / "final"
    document = json.loads(ordinary(folder / "evidence-manifest.json"))
    require(document.get("schema") == SCHEMA and document.get("run_id") == run_id
            and document.get("operation_id") == parts[3], "EVIDENCE_RUN_BINDING_INVALID")
    indexed = next((item for item in document["files"] if item["id"] == entry.get("id")), None)
    require(indexed is not None and all(entry.get(key) == indexed[key]
            for key in ("id", "path", "size", "sha256", "role")), "EVIDENCE_FILE_NOT_INDEXED")
    raw = ordinary(folder.joinpath(*relative(indexed["path"]).parts))
    require(len(raw) == indexed["size"] and digest(raw) == indexed["sha256"], "EVIDENCE_FILE_DIGEST_CHANGED")
    return raw
