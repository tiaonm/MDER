# 原字节、解析视图和公共定位分离；本层只消费调用者已交付的字节／读取回调，不遍历任意路径。
"""Owned immutable source bytes and B1 coordinates; no path opening/traversal."""

from dataclasses import dataclass
from typing import Callable

import engine_protocol as ep

from .limits import Budget


# 持有快照原件、CRLF归一视图及语言；所有对外位置须转换回原件字节。
@dataclass(frozen=True)
class SourceUnit:
    prepared: ep.PreparedSource
    view: ep.SourceView
    language: str
    content: ep.ValidatedRecord

    # 路径来自已准备的清单项，不从解析器任意报告的路径取得。
    @property
    def path(self) -> str:
        return self.prepared.path

    # 原始BOM／CRLF仍保留，用于摘要与客户可回读证据。
    @property
    def raw(self) -> bytes:
        return self.prepared.data

    # 解析器消费归一视图，不可拿此视图摘要替换原件SHA。
    @property
    def data(self) -> bytes:
        return self.view.data

    # 返回原始输入摘要，换行归一化不改来源身份。
    @property
    def sha256(self) -> str:
        return self.prepared.sha256

    # 行号和列都先核映射有效，列按字节而非Unicode字符计算。
    def view_offset(self, line: int, column_byte: int) -> int:
        if type(line) is not int or not 1 <= line <= len(self.view.view_line_starts):
            raise ep.ProtocolError(ep.ErrorCode.POSITION_INVALID, "$parser", "line outside source")
        value = self.view.view_line_starts[line - 1] + column_byte
        self.view.raw_offset(line, column_byte)
        return value

    # 将解析视图起止映射回原字节，再按PreparedSource核行列／范围及同快照绑定。
    def span(self, start: int, end: int) -> ep.SourceSpan:
        lo, hi = self.view.raw_byte_offset(start), self.view.raw_byte_offset(end)
        a, b = self.prepared.point(lo), self.prepared.point(hi)
        value = {
            "schema": "se.source_span/1", "protocol_version": ep.PROTOCOL_VERSION,
            **dict(self.prepared.binding), "path": self.path,
            "file_sha256": self.sha256, "start_byte": lo, "end_byte": hi,
            "start_line": a[0], "end_line": b[0],
            "start_column_byte": a[1], "end_column_byte": b[1],
        }
        return ep.validate_prepared_span(value, self.prepared).as_dict()

    # 没有完整范围时生成单点诊断锚；偏移仍需转换回含BOM／CRLF的原件。
    def anchor(self, offset: int) -> ep.DiagnosticAnchor:
        raw = self.view.raw_byte_offset(offset)
        row, col = self.prepared.point(raw)
        value = {
            "schema": "se.diagnostic_anchor/1", "protocol_version": ep.PROTOCOL_VERSION,
            **dict(self.prepared.binding), "path": self.path, "file_sha256": self.sha256,
            "offset": raw, "line": row, "column_byte": col,
        }
        return ep.validate("se.diagnostic_anchor/1", value).as_dict()

    # 仅文件级来源不伪造精确片段，引用绑定已经校验的ContentRef。
    def file_origin(self) -> ep.SourceFileOrigin:
        return {"kind": "source_file", "path": self.path, "content_ref": self.content.as_dict()}


# 先核manifest字节身份并计一次源码预算，再构造解析视图。
def prepare(manifest: dict, path: str, data: bytes, budget: Budget) -> SourceUnit:
    ep.source_bytes(manifest, path, data)
    budget.source(len(data))
    return prepare_owned(manifest, path, data)


# 调用方已核读授权／计量时复用的纯字节准备入口，不会自行打开路径绕过读取限制。
def prepare_owned(manifest: dict, path: str, data: bytes) -> SourceUnit:
    """After read accounting; also usable with caller-owned bytes, not an I/O bypass."""
    item = ep.source_bytes(manifest, path, data)
    prepared = ep.prepare_source(manifest, path, data)
    view = ep.make_source_view(data, language="python" if item["language_hint"] == "python" else "javascript",
                               normalize_crlf=True)
    return SourceUnit(prepared, view, item["language_hint"], ep.validate("se.content_ref/1", item["content_ref"]))


# 读取前先核精确ReadGrant，回调后再核实际原字节；回调不是worker从wire选择的插件。
class SourceReader:
    # 调用者注入作业、manifest、可信M上下文和预算，读取服务自身不猜这些事实。
    def __init__(self, job: dict, manifest: dict, context: ep.ReadContext,
                 reader: Callable[[dict, int], bytes], budget: Budget):
        self.job, self.manifest, self.context = job, manifest, context
        self.reader, self.budget = reader, budget

    # 只取清单内路径，先核单文件预算再读；回调失败、非bytes或摘要不符均拒绝。
    def fetch(self, path: str) -> bytes:
        ep.validate_path(path)
        item = next((x for x in self.manifest["files"] if x["path"] == path), None)
        if item is None:
            raise ep.ProtocolError(ep.ErrorCode.SCOPE_MISMATCH, "$source", "not an admitted input")
        ep.require_read(item["content_ref"], self.job["read_grants"], self.job, self.context)
        if item["bytes"] > self.budget.limits.max_file_bytes:
            from .limits import Interrupted
            raise Interrupted("file_bytes")
        try:
            raw = self.reader(item["content_ref"], item["bytes"])
        except (OSError, KeyError) as error:
            raise ep.ProtocolError(ep.ErrorCode.INPUT_UNAVAILABLE, "$source", "input unavailable") from error
        if type(raw) is not bytes:
            raise ep.ProtocolError(ep.ErrorCode.INPUT_UNAVAILABLE, "$source", "reader did not supply bytes")
        ep.source_bytes(self.manifest, path, raw)
        self.budget.source(len(raw))
        return raw

    # fetch负责读取授权与计量，此处不重复扣文件额度，只为真实已读字节建SourceUnit。
    def read(self, path: str) -> SourceUnit:
        return prepare_owned(self.manifest, path, self.fetch(path))
