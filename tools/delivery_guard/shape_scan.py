# 名字虽为shape_scan，此模块只查ZIP中JSON宿主绝对路径，不是D8的口令／Cookie形态扫描。
# 核的是实际最终归档字节，不解压到宿主；新增任何成员后必须重扫新摘要。
"""Inspect a ZIP's JSON strings for host paths, without extracting or editing it.

This is a portability check, not a secret scanner or export authorization. Findings
contain locations and categories, never matched string values. The digest covers
the exact archive bytes inspected; adding any member requires a fresh scan.
"""
from __future__ import annotations

from collections import Counter
import hashlib
from io import BytesIO
import json
from pathlib import Path, PurePosixPath
import re
import stat
import struct
import time
import zipfile

MAX_ARCHIVE_BYTES = 16 * 1024 * 1024
MAX_EXPANDED_BYTES = 16 * 1024 * 1024
MAX_MEMBERS = 4096
MAX_MEMBER_BYTES = 4 * 1024 * 1024
MAX_JSON_DEPTH = 128
MAX_EMBEDDED_DEPTH = 16
MAX_JSON_NODES = 1_000_000
MAX_FINDINGS = 10_000
MAX_SCAN_SECONDS = 60

# Deliberately search at every offset, including quoted command arguments.
# The lookbehind on forward UNC avoids treating the slashes in https:// as UNC.
PATH_PATTERNS = (
    ("windows_drive_absolute", re.compile(r"[A-Za-z]:[\\/]")),
    ("windows_unc_absolute", re.compile(r"\\\\[^\\/\s\"'<>]+[\\/][^\\/\s\"'<>]+")),
    ("forward_unc_absolute", re.compile(r"(?<![:/])//(?!/)[^/\\\s\"'<>]+/[^/\\\s\"'<>]+")),
    ("unix_home_absolute", re.compile(r"/home/")),
    ("mac_users_absolute", re.compile(r"/Users/")),
    ("wsl_drive_absolute", re.compile(r"/mnt/[A-Za-z]/")),
    ("docker_host_state_absolute", re.compile(r"/var/lib/docker/")),
    ("containerd_host_state_absolute", re.compile(r"/var/lib/containerd/")),
    ("desktop_host_state_absolute", re.compile(r"/run/desktop/")),
    ("file_url_unc_absolute", re.compile(r"file://(?!/|localhost(?:/|$))[^/\\\s\"'<>]+/[^/\\\s\"'<>]+", re.I)),
)
_RESERVED_NAME = re.compile(r"^(?:con|prn|aux|nul|com[1-9]|lpt[1-9])(?:\.|$)", re.I)
_ORDINARY_URI_SCHEME = re.compile(r"\b(?:https?|file)://", re.I)


# 不安全归档边界直接异常拒绝，错误只带类别，不携带原文或秘密。
class ShapeScanError(ValueError):
    """Unsafe archive boundary, reported without including archive contents."""


# JSON对象保留键值对原次序和重复项；不能让json默认后值覆盖隐藏重复字段。
class _ObjectPairs(list):
    """Keep every object key so duplicate fields cannot disappear during parsing."""


# 任意字符串位置查路径类别，排除http／file协议冒号被误认成单字母盘符。
def _path_kinds(value):
    # The final letter in https:// and file:// is not a one-letter drive.
    scheme_colons = {match.end() - 3 for match in _ORDINARY_URI_SCHEME.finditer(value)}
    kinds = []
    for kind, pattern in PATH_PATTERNS:
        if any(kind != "windows_drive_absolute" or match.start() + 1 not in scheme_colons
               for match in pattern.finditer(value)):
            kinds.append(kind)
    return kinds


# JSON Pointer转义~与/，让位置引用不因键包含分隔符失真。
def _pointer_part(value):
    return value.replace("~", "~0").replace("/", "~1")


# 保留重复键并禁止非有限数；该函数只解析完整JSON，不执行字符串命令。
def _parse_json(raw):
    # NaN／Infinity不是可接受的交付JSON，不能规范化成空值后继续。
    def non_finite(_value):
        raise ValueError("non_finite_json_number")

    return json.loads(raw, object_pairs_hook=_ObjectPairs, parse_constant=non_finite)


# 先核本地文件及16MiB输入上限，再读实际字节交扫描器；不改归档、不做解压。
def scan_public_zip(path) -> dict:
    """Read a bounded local ZIP without extracting it, then scan its actual bytes."""
    path = Path(path)
    try:
        if path.is_symlink() or not path.is_file() or path.stat().st_size > MAX_ARCHIVE_BYTES:
            raise ShapeScanError("archive_path_or_size_denied")
        with path.open("rb") as source:
            raw_archive = source.read(MAX_ARCHIVE_BYTES + 1)
    except OSError:
        raise ShapeScanError("archive_read_failed") from None
    return scan_archive_bytes(raw_archive)


# 归档边界、成员和展开预算先核；内容风险作为findings返回，结构不可信直接异常。
# 所有扩展名都尝试完整JSON，非JSON正文、base64等编码明确不在覆盖内。
def scan_archive_bytes(raw_archive: bytes) -> dict:
    """Return a digest-bound portability result for already-read actual ZIP bytes.

    Every .json member must parse. Every other member is also attempted as one
    complete JSON document, regardless of suffix. JSON encoded inside a JSON
    string is recursively inspected. Non-JSON bodies and arbitrary encodings
    (including base64 and percent encoding) are explicitly outside that coverage.
    Nested ZIPs are blocked rather than silently omitted. Unsafe ZIP boundaries
    raise ShapeScanError; content-level blockers are returned in findings.
    """
    if not isinstance(raw_archive, bytes):
        raise ShapeScanError("archive_bytes_required")
    if len(raw_archive) > MAX_ARCHIVE_BYTES:
        raise ShapeScanError("archive_size_limit")
    started = time.monotonic()
    findings = []
    coverage = {
        "members_total": 0, "directory_members": 0, "file_members": 0,
        "member_bodies_read": 0, "json_parse_attempts": 0,
        "required_json_members": 0, "json_members_scanned": 0,
        "non_json_members": 0, "invalid_json_members": 0,
        "opaque_nested_archives": 0, "embedded_json_documents_scanned": 0,
        "json_nodes_scanned": 0, "json_string_values_scanned": 0,
        "json_object_keys_scanned": 0, "metadata_fields_scanned": 0,
        "metadata_json_documents_scanned": 0,
    }
    expanded = 0

    # 用单调时钟核60秒扫描窗口，超限不输出“检查完成”。
    def check_budget():
        if time.monotonic() - started > MAX_SCAN_SECONDS:
            raise ShapeScanError("portability_scan_deadline")

    # 发现数也有上限，输出成员／位置／类别，不输出匹配值。
    def add_finding(member, pointer, kind, **location):
        if len(findings) >= MAX_FINDINGS:
            raise ShapeScanError("finding_count_limit")
        findings.append({"member": member, "json_pointer": pointer, "kind": kind, **location})

    # 同一值可命中多个路径类别，逐类留定位而不把原值复制到报告。
    def inspect_string(value, member, pointer, **location):
        for kind in _path_kinds(value):
            add_finding(member, pointer, kind, **location)

    # ZIP注释和成员名同样检查；可解析为完整JSON的元数据还递归检查其字段。
    def inspect_metadata(raw, member, location):
        coverage["metadata_fields_scanned"] += 1
        # UTF-8 and the ZIP legacy encoding cover ordinary text metadata; all
        # opaque ZIP extra fields are refused separately.
        text = raw.decode("utf-8", errors="replace") if isinstance(raw, bytes) else raw
        inspect_string(text, member, "", location=location)
        try:
            value = _parse_json(raw)
        except (ValueError, UnicodeError, TypeError):
            return
        except RecursionError:
            add_finding(member, "", "json_depth_limit", location=location)
            return
        coverage["metadata_json_documents_scanned"] += 1
        walk(value, member, metadata_location=location)

    # 递归核对象键、值、数组及字符串内完整JSON；重复键与超深嵌套显式保留阻断。
    # 路径形状或嵌入JSON的键不再拼进后代Pointer，以序号定位避免扫描结果二次泄露宿主路径。
    def walk(value, member, pointer="", depth=0, embedded_depth=0, **location):
        check_budget()
        coverage["json_nodes_scanned"] += 1
        if coverage["json_nodes_scanned"] > MAX_JSON_NODES:
            raise ShapeScanError("json_node_limit")
        if depth > MAX_JSON_DEPTH:
            add_finding(member, pointer, "json_depth_limit", **location)
            return
        if isinstance(value, _ObjectPairs):
            seen_keys = set()
            for index, (key, child) in enumerate(value):
                coverage["json_object_keys_scanned"] += 1
                key_kinds = _path_kinds(key)
                if key in seen_keys:
                    add_finding(member, pointer, "duplicate_json_key", location="object_key", key_index=index)
                seen_keys.add(key)
                walk(key, member, pointer, depth + 1, embedded_depth,
                     location="object_key", key_index=index)
                # A path-shaped key must not reappear in its children's pointer.
                # The pointer then identifies the nearest safe ancestor; ordinal
                # indexes identify the redacted branch without printing its key.
                try:
                    _parse_json(key)
                    key_is_encoded_json = True
                except (ValueError, TypeError):
                    key_is_encoded_json = False
                except RecursionError:
                    key_is_encoded_json = True
                redact_pointer = bool(key_kinds) or key_is_encoded_json
                child_pointer = pointer if redact_pointer else pointer + "/" + _pointer_part(key)
                child_location = dict(location)
                if redact_pointer:
                    child_location.update(pointer_redacted=True, key_index=index)
                walk(child, member, child_pointer, depth + 1, embedded_depth, **child_location)
        elif isinstance(value, list):
            for index, child in enumerate(value):
                walk(child, member, pointer + "/" + str(index), depth + 1, embedded_depth, **location)
        elif isinstance(value, str):
            is_key = location.get("location") == "object_key"
            if not is_key:
                coverage["json_string_values_scanned"] += 1
            inspect_string(value, member, pointer, **{"location": "string_value", **location})
            # No fragments, commands, base64, or arbitrary escapes are executed or
            # interpreted: only a complete, syntactically valid JSON document.
            try:
                nested = _parse_json(value)
            except (ValueError, TypeError):
                return
            except RecursionError:
                add_finding(member, pointer, "embedded_json_depth_limit", **location)
                return
            if embedded_depth >= MAX_EMBEDDED_DEPTH:
                add_finding(member, pointer, "embedded_json_depth_limit", **location)
                return
            coverage["embedded_json_documents_scanned"] += 1
            nested_location = dict(location)
            nested_location.pop("location", None)
            nested_location["embedded_json_depth"] = embedded_depth + 1
            if is_key:
                nested_location["embedded_from_object_key"] = True
            walk(nested, member, pointer, depth + 1, embedded_depth + 1,
                 **nested_location)

    try:
        with zipfile.ZipFile(BytesIO(raw_archive)) as archive:
            members = archive.infolist()
            coverage["members_total"] = len(members)
            if not 1 <= len(members) <= MAX_MEMBERS:
                raise ShapeScanError("archive_member_count_limit")
            # Reject executable prefixes and unaccounted trailing bytes. ZIP64
            # is unnecessary under these budgets; opaque extra fields are denied.
            # 首本地头必须从0开始且尾部是已解释的EOCD／注释，拒绝可执行前缀或未计量附加尾巴。
            eocd_start = len(raw_archive) - 22 - len(archive.comment)
            if members[0].header_offset != 0 or raw_archive[eocd_start:eocd_start + 4] != b"PK\x05\x06":
                raise ShapeScanError("archive_prefix_or_trailer_denied")
            inspect_metadata(archive.comment, None, "archive_comment")
            seen = {}
            local_regions = []
            for info in members:
                check_budget()
                name = info.filename
                normal = name.rstrip("/") if info.is_dir() else name
                parts = PurePosixPath(normal).parts
                mode = info.external_attr >> 16
                if (info.orig_filename != name or not normal or normal.startswith("/")
                        or "\\" in normal or ":" in normal
                        or any(ord(c) < 32 or ord(c) == 127 for c in normal)
                        or any(p in {"", ".", ".."} for p in normal.split("/"))
                        or any(p.endswith((" ", ".")) or _RESERVED_NAME.match(p) for p in parts)
                        or normal.casefold() in seen
                        or stat.S_IFMT(mode) not in {0, stat.S_IFREG, stat.S_IFDIR}
                        or info.flag_bits & (1 | 64)):
                    raise ShapeScanError("unsafe_or_ambiguous_archive_member")
                seen[normal.casefold()] = info.is_dir()
                if info.extra:
                    raise ShapeScanError("opaque_archive_extra_metadata")
                # Inspect local headers too: central-directory extras do not
                # expose local-only extras or unaudited padding between members.
                offset = info.header_offset
                if offset < 0 or offset + 30 > archive.start_dir:
                    raise ShapeScanError("archive_local_header_invalid")
                # 中央目录之外还核本地头的标记、长度、CRC与名称，不能让只在local header的隐藏数据漏检。
                local = struct.unpack_from("<4s5H3I2H", raw_archive, offset)
                signature, _version, flags, compression, _time, _date, crc, compressed, size, name_bytes, extra_bytes = local
                if (signature != b"PK\x03\x04" or flags != info.flag_bits
                        or compression != info.compress_type or crc != info.CRC
                        or compressed != info.compress_size or size != info.file_size
                        or flags & ~(0x800 | 0x6)):
                    raise ShapeScanError("archive_local_header_invalid")
                if extra_bytes:
                    raise ShapeScanError("opaque_archive_extra_metadata")
                encoded_name = raw_archive[offset + 30:offset + 30 + name_bytes]
                try:
                    local_name = encoded_name.decode("utf-8" if flags & 0x800 else "cp437")
                except UnicodeError:
                    raise ShapeScanError("archive_local_header_invalid") from None
                if local_name != info.orig_filename:
                    raise ShapeScanError("archive_local_header_invalid")
                local_end = offset + 30 + name_bytes + extra_bytes + info.compress_size
                if local_end > archive.start_dir:
                    raise ShapeScanError("archive_local_header_invalid")
                local_regions.append((offset, local_end))
                if info.compress_type not in {zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED}:
                    raise ShapeScanError("archive_compression_denied")
                if info.file_size > MAX_MEMBER_BYTES or info.file_size < 0:
                    raise ShapeScanError("archive_member_size_limit")
                expanded += info.file_size
                if expanded > MAX_EXPANDED_BYTES:
                    raise ShapeScanError("expanded_archive_size_limit")
                inspect_metadata(name, name, "member_name")
                inspect_metadata(info.comment, name, "member_comment")
                coverage["metadata_fields_scanned"] += 1  # empty, verified extra
                body = archive.read(info)
                coverage["member_bodies_read"] += 1
                if len(body) != info.file_size:
                    raise ShapeScanError("archive_member_length_mismatch")
                if info.is_dir():
                    coverage["directory_members"] += 1
                    if body:
                        raise ShapeScanError("directory_member_has_content")
                    continue
                coverage["file_members"] += 1
                required_json = normal.lower().endswith(".json")
                coverage["required_json_members"] += int(required_json)
                if (normal.lower().endswith(".zip") or body.startswith((b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08"))
                        or zipfile.is_zipfile(BytesIO(body))):
                    coverage["opaque_nested_archives"] += 1
                    add_finding(name, "", "opaque_nested_archive", location="member_body")
                    continue
                coverage["json_parse_attempts"] += 1
                try:
                    value = _parse_json(body)
                except (ValueError, UnicodeError, TypeError):
                    if required_json:
                        coverage["invalid_json_members"] += 1
                        add_finding(name, "", "invalid_json", location="member_body")
                    else:
                        coverage["non_json_members"] += 1
                    continue
                except RecursionError:
                    coverage["invalid_json_members"] += 1
                    add_finding(name, "", "json_depth_limit", location="member_body")
                    continue
                coverage["json_members_scanned"] += 1
                walk(value, name)
            # A regular file cannot also be an ancestor of another member.
            for normal in seen:
                for parent in PurePosixPath(normal).parents:
                    if parent.as_posix() in seen and not seen[parent.as_posix()]:
                        raise ShapeScanError("archive_file_directory_conflict")
            # 所有本地成员区域须无空洞连续覆盖到中央目录，不接受未解释padding或夹带区域。
            expected_offset = 0
            for offset, end in sorted(local_regions):
                if offset != expected_offset:
                    raise ShapeScanError("archive_opaque_local_gap")
                expected_offset = end
            if expected_offset != archive.start_dir:
                raise ShapeScanError("archive_opaque_local_gap")
    except (zipfile.BadZipFile, RuntimeError, NotImplementedError, EOFError, OSError, OverflowError):
        raise ShapeScanError("archive_read_failed") from None

    return {
        "schema": "delivery-json-portability-scan/v1",
        "archive_sha256": hashlib.sha256(raw_archive).hexdigest(),
        "archive_bytes_scanned": len(raw_archive),
        "members_scanned": len(members), "expanded_bytes_scanned": expanded,
        "coverage": coverage,
        "coverage_limits": {
            "complete_json_documents_only": True,
            "all_member_extensions_attempted": True,
            "nested_json_strings_scanned": True,
            "opaque_nested_archives_blocked": True,
            "base64_or_arbitrary_encoding_decoded": False,
            "non_json_member_text_scanned": False,
            "secret_shape_gate_replaced": False,
        },
        "path_categories": [kind for kind, _ in PATH_PATTERNS],
        "findings": findings,
        "finding_counts": dict(Counter(item["kind"] for item in findings)),
        "status": "blocked" if findings else "portability_scan_complete",
        "portability_passed": not findings,
        # 即使无路径命中也固定不授予导出权限；调用方需继续满足其他证据与秘密门。
        "export_authorized": False,
        "elapsed_seconds": round(time.monotonic() - started, 6),
    }
