"""Owned immutable source bytes and B1 coordinates; no path opening/traversal."""

from dataclasses import dataclass
from typing import Callable

import engine_protocol as ep
from engine_protocol.schema_registry import _encode_checked_record
from engine_protocol.sources import _check_prepared_span_fields

from .limits import Budget


@dataclass(frozen=True)
class SourceUnit:
    prepared: ep.PreparedSource
    view: ep.SourceView
    language: str
    content: ep.ValidatedRecord

    @property
    def path(self) -> str:
        return self.prepared.path

    @property
    def raw(self) -> bytes:
        return self.prepared.data

    @property
    def data(self) -> bytes:
        return self.view.data

    @property
    def sha256(self) -> str:
        return self.prepared.sha256

    def view_offset(self, line: int, column_byte: int) -> int:
        if type(line) is not int or not 1 <= line <= len(self.view.view_line_starts):
            raise ep.ProtocolError(ep.ErrorCode.POSITION_INVALID, "$parser", "line outside source")
        value = self.view.view_line_starts[line - 1] + column_byte
        self.view.raw_offset(line, column_byte)
        return value

    def _interval(self, start: int, end: int):
        """Private offset proof for IR construction, not a serialized B1 record."""
        # A source interval must be non-empty before constructing B1 wire data.
        # EOF/empty-file positions remain available through anchor(), unchanged.
        if type(start) is not int or type(end) is not int or not 0 <= start < end <= len(self.data):
            raise ep.ProtocolError(ep.ErrorCode.POSITION_INVALID, "$span", "non-empty in-view interval required")
        lo, hi = self.view.raw_byte_offset(start), self.view.raw_byte_offset(end)
        a, b = self.prepared.point(lo), self.prepared.point(hi)
        return lo, hi, a, b

    def span(self, start: int, end: int) -> ep.SourceSpan:
        lo, hi, a, b = self._interval(start, end)
        value = {
            "schema": "se.source_span/1", "protocol_version": ep.PROTOCOL_VERSION,
            **dict(self.prepared.binding), "path": self.path,
            "file_sha256": self.sha256, "start_byte": lo, "end_byte": hi,
            "start_line": a[0], "end_line": b[0],
            "start_column_byte": a[1], "end_column_byte": b[1],
        }
        # The public row still receives its complete schema/domain/byte-bound
        # and exact source-coordinate checks. It returns an owned dict, so an
        # intermediate frozen record + immediate deep thaw serves no purpose.
        private, _raw = _encode_checked_record("se.source_span/1", value)
        _check_prepared_span_fields(private, self.prepared)
        return private

    def anchor(self, offset: int) -> ep.DiagnosticAnchor:
        raw = self.view.raw_byte_offset(offset)
        row, col = self.prepared.point(raw)
        value = {
            "schema": "se.diagnostic_anchor/1", "protocol_version": ep.PROTOCOL_VERSION,
            **dict(self.prepared.binding), "path": self.path, "file_sha256": self.sha256,
            "offset": raw, "line": row, "column_byte": col,
        }
        return ep.validate("se.diagnostic_anchor/1", value).as_dict()

    def file_origin(self) -> ep.SourceFileOrigin:
        return {"kind": "source_file", "path": self.path, "content_ref": self.content.as_dict()}


def prepare(manifest: dict, path: str, data: bytes, budget: Budget) -> SourceUnit:
    ep.source_bytes(manifest, path, data)
    budget.source(len(data))
    return prepare_owned(manifest, path, data)


def prepare_owned(manifest: dict, path: str, data: bytes) -> SourceUnit:
    """After read accounting; also usable with caller-owned bytes, not an I/O bypass."""
    item = ep.source_bytes(manifest, path, data)
    prepared = ep.prepare_source(manifest, path, data)
    view = ep.make_source_view(data, language="python" if item["language_hint"] == "python" else "javascript",
                               normalize_crlf=True)
    return SourceUnit(prepared, view, item["language_hint"], ep.validate("se.content_ref/1", item["content_ref"]))


class SourceReader:
    def __init__(self, job: dict, manifest: dict, context: ep.ReadContext,
                 reader: Callable[[dict, int], bytes], budget: Budget):
        self.job, self.manifest, self.context = job, manifest, context
        self.reader, self.budget = reader, budget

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

    def read(self, path: str) -> SourceUnit:
        return prepare_owned(self.manifest, path, self.fetch(path))
