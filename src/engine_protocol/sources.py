# 源码身份、UTF-8视图及原始字节坐标契约；本层只处理管理侧传入字节，不打开目标文件。
"""Source identity, UTF-8 views and raw-byte locations; never opens target files."""

from bisect import bisect_right
from dataclasses import dataclass
import re
from types import MappingProxyType
import unicodedata
from typing import Any, TypedDict

from .bindings import SnapshotBinding, ValidatedRecord, assert_binding, binding_dict
from .canonical import canonical_bytes, object_digest, sha256_bytes
from .errors import ErrorCode as E, fail
from .references import ObjectRef, ContentRef, InventoryEntryRef, verify_object_ref, verify_ref_bytes
from .schema_registry import validate
from .versions import MAX_FILE_BYTES, MAX_SOURCE_BYTES, PROTOCOL_VERSION


class SourceSpan(SnapshotBinding):
    schema: str
    protocol_version: str
    path: str
    file_sha256: str
    start_byte: int
    end_byte: int
    start_line: int
    end_line: int
    start_column_byte: int
    end_column_byte: int


class InventoryEntry(TypedDict):
    path: str
    bytes: int
    sha256: str
    disposition: str
    reason_code: str | None


class SourceInventory(SnapshotBinding):
    schema: str
    protocol_version: str
    id: str
    legacy_source_manifest_ref: "ObjectRef | None"
    entries: list[InventoryEntry]


class ManifestFile(TypedDict):
    path: str
    bytes: int
    sha256: str
    language_hint: str
    content_ref: "ContentRef"


class Exclusion(TypedDict):
    path: str
    reason_code: str
    source_inventory_entry_ref: "InventoryEntryRef"


class FrontendRequirement(TypedDict):
    frontend_id: str
    frontend_version: str
    implementation_ref: "ObjectRef"
    language: str
    declared_syntax: list[str]


class FrontendDescriptor(SnapshotBinding, FrontendRequirement):
    schema: str
    protocol_version: str
    id: str


class ScopeView(TypedDict):
    scope_id: str
    allowed_source_paths: list[str]
    task_purposes: list[str]


class AnalysisManifest(SnapshotBinding):
    schema: str
    protocol_version: str
    id: str
    source_inventory_ref: "ObjectRef"
    files: list[ManifestFile]
    exclusions: list[Exclusion]
    language_frontends: list[FrontendRequirement]
    scope: ScopeView
    policy_ref: "ObjectRef"
    budget_ref: "ObjectRef"


class DiagnosticAnchor(SnapshotBinding):
    schema: str
    protocol_version: str
    path: str
    file_sha256: str
    offset: int
    line: int
    column_byte: int


_DEVICE = re.compile(r"^(CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(?:\.|$)", re.I)
_CODING = re.compile(br"coding[=:]\s*([-\w.]+)")


# NFC与casefold只用于检测可移植路径冲突，不能拿归一化键替换原始成员名。
def path_key(path: str) -> str:
    validate_path(path)
    return unicodedata.normalize("NFC", path).casefold()


# 限定可移植相对POSIX路径，拒绝设备名、控制符、父目录及Windows不安全分量。
def validate_path(path: str) -> None:
    if type(path) is not str or not path or len(path.encode("utf-8")) > 1024:
        fail(E.SCHEMA_INVALID, "$path", "invalid path size")
    if path.startswith("/") or "\\" in path or any(ord(c) < 32 or ord(c) == 127 for c in path):
        fail(E.SCHEMA_INVALID, "$path", "invalid relative POSIX path")
    if any(c in path for c in ':<>"|?*'):
        fail(E.SCHEMA_INVALID, "$path", "non-portable path")
    for part in path.split("/"):
        if part in ("", ".", "..") or part.endswith((".", " ")) or _DEVICE.match(part):
            fail(E.SCHEMA_INVALID, "$path", "invalid path component")


def _paths(paths: list[str]) -> None:
    keys = [path_key(path) for path in paths]
    if len(keys) != len(set(keys)):
        fail(E.SCHEMA_INVALID, "$paths", "duplicate or normalized case collision")
    if paths != sorted(paths, key=lambda x: x.encode("utf-8")):
        fail(E.SCHEMA_INVALID, "$paths", "path order is not canonical")


# 每个未纳入条目必须留原因，纳入文件受单文件预算约束；旧清单引用也要绑定同快照。
def validate_inventory(inventory: dict[str, Any]) -> ValidatedRecord:
    record = validate("se.source_inventory/1", inventory)
    _paths([item["path"] for item in inventory["entries"]])
    for entry in inventory["entries"]:
        if entry["disposition"] == "included":
            if entry["reason_code"] is not None or entry["bytes"] > MAX_FILE_BYTES:
                fail(E.SCHEMA_INVALID, "$.entries", "included entry reason/size")
        elif entry["reason_code"] is None:
            fail(E.SCHEMA_INVALID, "$.entries", "non-included reason missing")
    if inventory["legacy_source_manifest_ref"] is not None:
        assert_binding(inventory["legacy_source_manifest_ref"], inventory, job=False)
    return record


# included与exclusions须精确分割inventory，scope源集合、原大小摘要及内容引用逐条闭合。
def validate_manifest(manifest: dict[str, Any], inventory: dict[str, Any]) -> ValidatedRecord:
    validate_inventory(inventory)
    record = validate("se.analysis_manifest/1", manifest)
    assert_binding(manifest, inventory, job=False)
    verify_object_ref(manifest["source_inventory_ref"], inventory, kind="source_inventory")
    entries = {entry["path"]: entry for entry in inventory["entries"]}
    _paths([item["path"] for item in manifest["files"]])
    _paths([item["path"] for item in manifest["exclusions"]])
    included = {key for key, value in entries.items() if value["disposition"] == "included"}
    if {item["path"] for item in manifest["files"]} != included:
        fail(E.ARTIFACT_INTEGRITY, "$.files", "inventory inclusion does not close")
    if {item["path"] for item in manifest["exclusions"]} != set(entries) - included:
        fail(E.ARTIFACT_INTEGRITY, "$.exclusions", "inventory exclusions do not close")
    if manifest["scope"]["allowed_source_paths"] != [item["path"] for item in manifest["files"]]:
        fail(E.SCOPE_MISMATCH, "$.scope", "scope source set differs")
    total = 0
    if len({item["content_ref"]["content_id"] for item in manifest["files"]}) != len(manifest["files"]):
        fail(E.ARTIFACT_INTEGRITY, "$.files", "content ids must identify unique file members")
    for item in manifest["files"]:
        original = entries[item["path"]]
        if any(item[key] != original[key] for key in ("bytes", "sha256")):
            fail(E.ARTIFACT_INTEGRITY, "$.files", "source entry identity differs")
        content = item["content_ref"]
        assert_binding(content, manifest, job=False)
        if any(content[key] != item[key] for key in ("bytes", "sha256")):
            fail(E.ARTIFACT_INTEGRITY, "$.files.content_ref", "content identity differs")
        total += item["bytes"]
    if total > MAX_SOURCE_BYTES:
        fail(E.BUDGET_LIMIT, "$.files", "source total byte limit")
    for item in manifest["exclusions"]:
        original = entries[item["path"]]
        source_ref = item["source_inventory_entry_ref"]
        if source_ref["source_inventory_ref"] != manifest["source_inventory_ref"] or source_ref["path"] != item["path"]:
            fail(E.ARTIFACT_INTEGRITY, "$.exclusions", "exclusion inventory reference differs")
        if any(source_ref[key] != original[key] for key in ("bytes", "sha256")) or item["reason_code"] != original["reason_code"]:
            fail(E.ARTIFACT_INTEGRITY, "$.exclusions", "exclusion identity/reason differs")
    frontends = manifest["language_frontends"]
    languages = [item["language"] for item in frontends]
    if len(languages) != len(set(languages)) or len({item["frontend_id"] for item in frontends}) != len(frontends):
        fail(E.SCHEMA_INVALID, "$.language_frontends", "duplicate frontend")
    for key in ("policy_ref", "budget_ref"):
        assert_binding(manifest[key], manifest, job=False)
    return record


# 先核该路径属于清单并验证实际字节引用，不以文件名或目录名推断内容身份。
def source_bytes(manifest: dict[str, Any], path: str, data: bytes) -> dict[str, Any]:
    validate_path(path)
    item = next((item for item in manifest["files"] if item["path"] == path), None)
    if item is None:
        fail(E.SCOPE_MISMATCH, "$path", "file not in manifest")
    verify_ref_bytes(item["content_ref"], data)
    if len(data) > MAX_FILE_BYTES:
        fail(E.BUDGET_LIMIT, "$source", "source byte limit")
    return item


# 只支持严格UTF-8及既定布局，拒绝重复BOM、裸CR和Python的非UTF-8编码声明。
def _utf8(data: bytes, language: str) -> None:
    if type(data) is not bytes or len(data) > MAX_FILE_BYTES:
        fail(E.BUDGET_LIMIT, "$source", "invalid source byte size")
    try:
        data.decode("utf-8", errors="strict")
    except UnicodeError:
        fail(E.INPUT_ENCODING_UNSUPPORTED, "$source", "non UTF-8 source")
    if data.startswith(b"\xef\xbb\xbf\xef\xbb\xbf"):
        fail(E.INPUT_ENCODING_UNSUPPORTED, "$source", "multiple initial BOMs")
    if re.search(br"\r(?!\n)", data):
        fail(E.INPUT_ENCODING_UNSUPPORTED, "$source", "bare CR layout unsupported")
    if language == "python":
        view = data[3:] if data.startswith(b"\xef\xbb\xbf") else data
        lines = view.split(b"\n", 2)[:2]
        for i, line in enumerate(lines):
            stripped = line.lstrip(b" \t\f")
            if not stripped.startswith(b"#"):
                if stripped.strip(b"\r"):
                    break
                continue
            match = _CODING.search(stripped)
            if match:
                name = match[1].lower().replace(b"-", b"").replace(b"_", b"")
                if name != b"utf8":
                    fail(E.INPUT_ENCODING_UNSUPPORTED, "$source", "non UTF-8 declaration")
                break


# 原字节坐标不能切开UTF-8标量或CRLF；行列按原字节推导，不按字符数猜测。
def _point(data: bytes, offset: int) -> tuple[int, int]:
    if type(offset) is not int or not 0 <= offset <= len(data):
        fail(E.POSITION_INVALID, "$position", "offset out of range")
    if offset < len(data) and data[offset] & 0xC0 == 0x80:
        fail(E.POSITION_INVALID, "$position", "split UTF-8 scalar")
    if 0 < offset < len(data) and data[offset - 1:offset + 1] == b"\r\n":
        fail(E.POSITION_INVALID, "$position", "split CRLF")
    start = data.rfind(b"\n", 0, offset) + 1
    return data.count(b"\n", 0, offset) + 1, offset - start


# 非空区间及两端行列都回到同摘要原字节，且绑定同工作区／项目／快照。
def validate_span(span: dict[str, Any], data: bytes, manifest: dict[str, Any]) -> ValidatedRecord:
    record = validate("se.source_span/1", span)
    assert_binding(span, manifest, job=False)
    item = source_bytes(manifest, span["path"], data)
    _utf8(data, item["language_hint"])
    if span["file_sha256"] != sha256_bytes(data) or span["start_byte"] >= span["end_byte"]:
        fail(E.POSITION_INVALID, "$span", "source hash or non-empty interval differs")
    for prefix in ("start", "end"):
        point = _point(data, span[prefix + "_byte"])
        if point != (span[prefix + "_line"], span[prefix + "_column_byte"]):
            fail(E.POSITION_INVALID, "$span", "derived line/column differs")
    return record


def validate_anchor(anchor: dict[str, Any], data: bytes, manifest: dict[str, Any]) -> ValidatedRecord:
    record = validate("se.diagnostic_anchor/1", anchor)
    assert_binding(anchor, manifest, job=False)
    item = source_bytes(manifest, anchor["path"], data)
    _utf8(data, item["language_hint"])
    if anchor["file_sha256"] != sha256_bytes(data) or _point(data, anchor["offset"]) != (anchor["line"], anchor["column_byte"]):
        fail(E.POSITION_INVALID, "$anchor", "anchor identity/point differs")
    return record


@dataclass(frozen=True)
class PreparedSource:
    binding: Any
    path: str
    data: bytes
    sha256: str
    line_starts: tuple[int, ...]

    def point(self, offset: int) -> tuple[int, int]:
        if type(offset) is not int or not 0 <= offset <= len(self.data):
            fail(E.POSITION_INVALID, "$position", "offset out of range")
        if offset < len(self.data) and self.data[offset] & 0xC0 == 0x80:
            fail(E.POSITION_INVALID, "$position", "split UTF-8 scalar")
        if 0 < offset < len(self.data) and self.data[offset - 1:offset + 1] == b"\r\n":
            fail(E.POSITION_INVALID, "$position", "split CRLF")
        row = bisect_right(self.line_starts, offset) - 1
        return row + 1, offset - self.line_starts[row]


# 完成原字节和编码核对后缓存行起点，后续区间复核仍使用相同原数据与摘要。
def prepare_source(manifest: dict[str, Any], path: str, data: bytes) -> PreparedSource:
    item = source_bytes(manifest, path, data)
    _utf8(data, item["language_hint"])
    return PreparedSource(
        MappingProxyType(binding_dict(manifest, job=False)), path, data,
        sha256_bytes(data), tuple([0] + [i + 1 for i, b in enumerate(data) if b == 10]),
    )


# 利用已准备的原文及行索引复核区间，不接受其他路径或同名但不同摘要的文件。
def validate_prepared_span(span: dict[str, Any], source: PreparedSource) -> ValidatedRecord:
    record = validate("se.source_span/1", span)
    assert_binding(span, source.binding, job=False)
    if span["path"] != source.path or span["file_sha256"] != source.sha256 or span["start_byte"] >= span["end_byte"]:
        fail(E.POSITION_INVALID, "$span", "source identity/non-empty interval differs")
    for prefix in ("start", "end"):
        if source.point(span[prefix + "_byte"]) != (span[prefix + "_line"], span[prefix + "_column_byte"]):
            fail(E.POSITION_INVALID, "$span", "derived line/column differs")
    return record


@dataclass(frozen=True)
class SourceView:
    raw_sha256: str
    data: bytes
    raw_line_starts: tuple[int, ...]
    view_line_starts: tuple[int, ...]
    raw_line_ends: tuple[int, ...]
    bom_bytes: int

    # 把解析器字节列映射回物理行，并补回首行BOM；越过原行界限就拒绝。
    def raw_offset(self, line: int, column_byte: int) -> int:
        if type(line) is not int or type(column_byte) is not int or not 1 <= line <= len(self.raw_line_starts) or column_byte < 0:
            fail(E.POSITION_INVALID, "$view", "invalid parser point")
        start = self.raw_line_starts[line - 1] + (self.bom_bytes if line == 1 else 0)
        offset = start + column_byte
        if offset > self.raw_line_ends[line - 1]:
            fail(E.POSITION_INVALID, "$view", "parser column outside physical line")
        return offset

    def raw_byte_offset(self, view_byte: int) -> int:
        if type(view_byte) is not int or not 0 <= view_byte <= len(self.data):
            fail(E.POSITION_INVALID, "$view", "view byte outside range")
        row = bisect_right(self.view_line_starts, view_byte) - 1
        return self.raw_offset(row + 1, view_byte - self.view_line_starts[row])


# 解析视图可移除BOM并可选归一CRLF，原始摘要与两套行索引保留以便逆映射。
def make_source_view(data: bytes, *, language: str, normalize_crlf: bool = False) -> SourceView:
    if language not in ("python", "javascript") or type(normalize_crlf) is not bool:
        fail(E.SCHEMA_INVALID, "$view", "unsupported frontend view")
    _utf8(data, language)
    bom = 3 if data.startswith(b"\xef\xbb\xbf") else 0
    view = data[bom:]
    if normalize_crlf:
        view = view.replace(b"\r\n", b"\n")
    raw_starts = [0] + [i + 1 for i, b in enumerate(data) if b == 10]
    view_starts = [0] + [i + 1 for i, b in enumerate(view) if b == 10]
    raw_ends = []
    for i, start in enumerate(raw_starts):
        end = raw_starts[i + 1] - 1 if i + 1 < len(raw_starts) else len(data)
        if end > start and data[end - 1:end] == b"\r":
            end -= 1
        raw_ends.append(end)
    return SourceView(sha256_bytes(data), view, tuple(raw_starts), tuple(view_starts), tuple(raw_ends), bom)


# 先核视图仍对应同一原文，再生成并重新验证原字节区间，不让展示归一化改变证据位置。
def span_from_view(view: SourceView, manifest: dict[str, Any], path: str, original: bytes, start: int, end: int) -> SourceSpan:
    if view.raw_sha256 != sha256_bytes(original):
        fail(E.POSITION_INVALID, "$view", "view source changed")
    lo, hi = view.raw_byte_offset(start), view.raw_byte_offset(end)
    a, b = _point(original, lo), _point(original, hi)
    span = {
        "schema": "se.source_span/1", "protocol_version": PROTOCOL_VERSION,
        **binding_dict(manifest, job=False), "path": path,
        "file_sha256": view.raw_sha256, "start_byte": lo, "end_byte": hi,
        "start_line": a[0], "end_line": b[0],
        "start_column_byte": a[1], "end_column_byte": b[1],
    }
    validate_span(span, original, manifest)
    return span
