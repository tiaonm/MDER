# 安全源码原件的文件层：路径限定到工作区／上传，验证清单字节；不在此执行源码或修改数据库。
"""Immutable source-byte storage confined to one workspace and upload."""
import os
from pathlib import Path
import uuid

from .. import local_projects as lp
from .contracts import LIMITS, digest, identifier, relative_path, sha, fail


class SourceFiles:
    # 工作区必须是合法摘要标识，真实根目录固定上传命名空间，不能由清单改写任意宿主位置。
    def __init__(self, root, workspace):
        self.root = Path(root).resolve()
        sha(workspace)
        self.base = self.root / "runtime/security/v1/workspaces" / workspace / "uploads"
        lp.ordinary(self.base)

    def folder(self, upload_id):
        identifier(upload_id, "upload")
        return lp.ordinary(self.base / upload_id)

    # 上传ID和相对路径各按契约校验，再经ordinary核实际路径；不直接拼接不受信任的用户绝对路径。
    def path(self, upload_id, name):
        relative_path(name)
        return lp.ordinary(self.folder(upload_id) / "source" / name)

    # 按登记大小和摘要重读原件，并用单文件预算限制读取；缺失或变化不由快照元数据补成可用。
    def read(self, upload_id, entry):
        path = self.path(upload_id, entry["path"])
        try:
            if not path.is_file() or path.stat().st_size != entry["bytes"]:
                fail("SOURCE_UNAVAILABLE", "源码文件缺失或大小不一致，未将快照作为有效材料。", 409)
            with path.open("rb") as stream:
                raw = stream.read(LIMITS["file_bytes"] + 1)
            if len(raw) != entry["bytes"] or digest(raw) != entry["sha256"]:
                fail("SOURCE_CHANGED", "源码摘要不一致，请保留原件并重新导入。", 409)
            return raw
        except OSError:
            fail("SOURCE_UNAVAILABLE", "当前源码原件无法读取，请保留上传标识。", 409)

    # 调用者负责入站清单与raw核对；已有文件只接受同一内容，新文件经同卷临时文件fsync后排他发布。
    # 不覆盖已存在目标；并发发布冲突回读登记摘要，临时文件在finally清理，不删除已发布原件。
    def write(self, upload_id, entry, raw):
        path = self.path(upload_id, entry["path"])
        if path.exists():
            if self.read(upload_id, entry) != raw:
                fail("SOURCE_CONFLICT", "原文件与本批内容不同，未覆盖。", 409)
            return
        path.parent.mkdir(parents=True, exist_ok=True)
        lp.ordinary(path.parent)
        incoming = self.folder(upload_id) / "incoming"
        incoming.mkdir(parents=True, exist_ok=True)
        lp.ordinary(incoming)
        temporary = incoming / (uuid.uuid4().hex + ".part")
        try:
            with temporary.open("xb") as stream:
                stream.write(raw)
                stream.flush()
                os.fsync(stream.fileno())
            try:
                # Publish without replacing an existing file. Both paths are
                # on the same volume; a failed publish cannot expose half bytes.
                # 硬链接只发布完整临时字节且不替换目标；这不等于数据库事务能回滚文件或已证明整卷故障耐久。
                os.link(temporary, path)
            except FileExistsError:
                self.read(upload_id, entry)
        except OSError:
            fail("SOURCE_WRITE", "源文件未确认写入，请保留上传标识并重试同一批。", 409)
        finally:
            temporary.unlink(missing_ok=True)

    # 遍历实际目录核预算、额外文件、缺失文件及每个原件的字节和摘要；文件集合完全相等才允许上游提交快照。
    def verify(self, upload):
        expected = {item["path"]: item for item in upload["files"]}
        source = self.folder(upload["id"]) / "source"
        actual, directory_count = set(), 0
        if not source.is_dir():
            fail("UPLOAD_INCOMPLETE", "源文件尚未全部上传。", 409)
        for parent, directories, names in os.walk(lp.ordinary(source), followlinks=False):
            directory_count += 1
            if directory_count > LIMITS["directories"]:
                fail("SOURCE_DIRECTORY_LIMIT", "实际目录集合超过预算，未提交快照。", 409)
            for directory in directories:
                lp.ordinary(Path(parent) / directory)
            for name in names:
                path = lp.ordinary(Path(parent) / name)
                relative = path.relative_to(source).as_posix()
                if relative not in expected:
                    fail("SOURCE_SET_CHANGED", "上传目录含清单之外文件，未提交快照。", 409)
                actual.add(relative)
                self.read(upload["id"], expected[relative])
        if actual != set(expected):
            fail("UPLOAD_INCOMPLETE", "源文件集合尚未完整送达，未提交快照。", 409)
