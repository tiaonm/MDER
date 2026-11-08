"""有界读取固定源码ZIP；只返回原字节和清单，不解包、导入或执行项目。"""
from __future__ import annotations

import hashlib
import io
from pathlib import Path
import re
import stat
import unicodedata
import zipfile

MAX_ARCHIVE_BYTES = 8 * 1024 * 1024
MAX_MEMBERS = 5000
MAX_MEMBER_BYTES = 2 * 1024 * 1024
MAX_TOTAL_BYTES = 64 * 1024 * 1024
MAX_SELECTED_FILES = 32
MAX_SELECTED_BYTES = 1024 * 1024
CHUNK_BYTES = 64 * 1024
EXCLUDED_DIRECTORIES = frozenset(('node_modules', 'vendor', 'public', 'assets', 'static'))
SOURCE_SUFFIXES = ('.py', '.js', '.mjs', '.cjs')
_RESERVED = re.compile(r'^(?:CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(?:\.|$)', re.I)
_META = re.compile(r'^(README|LICENSE|LICENCE)(?:\.(?:md|markdown|rst|txt))?$', re.I)


class SourceArchiveError(ValueError):
    """稳定原因码，不把源码或任意归档内容拼入报错。"""


def _require(condition, code):
    if not condition:
        raise SourceArchiveError(code)


def _name(info):
    name = info.orig_filename
    # orig_filename保留被ZipInfo截断的NUL；只检查filename会漏掉歧义别名。
    _require(type(name) is str and bool(name), 'MEMBER_NAME_INVALID')
    _require(not name.startswith('/') and '\\' not in name and ':' not in name,
             'MEMBER_PATH_UNSAFE')
    _require(name == info.filename, 'MEMBER_NAME_INVALID')
    _require(not any(unicodedata.category(ch) in ('Cc', 'Cs') for ch in name), 'MEMBER_NAME_INVALID')
    is_dir = name.endswith('/')
    parts = name[:-1].split('/') if is_dir else name.split('/')
    _require(all(part and part not in ('.', '..') and part == part.strip()
                 and not part.endswith(('.', ' ')) and unicodedata.normalize('NFC', part) == part
                 and not _RESERVED.match(part) for part in parts), 'MEMBER_PATH_UNSAFE')
    mode = (info.external_attr >> 16) & 0xFFFF
    kind = stat.S_IFMT(mode)
    _require(kind != stat.S_IFLNK, 'MEMBER_SYMLINK')
    _require(kind in (0, stat.S_IFDIR if is_dir else stat.S_IFREG), 'MEMBER_KIND_INVALID')
    _require(not (info.external_attr & 0x10) or is_dir, 'MEMBER_DIRECTORY_INVALID')
    _require(not is_dir or info.file_size == 0, 'MEMBER_DIRECTORY_INVALID')
    _require(not info.flag_bits & 1, 'MEMBER_ENCRYPTED')
    _require(info.compress_type in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED),
             'MEMBER_COMPRESSION_UNSUPPORTED')
    return parts, is_dir


def _selection(parts, is_dir):
    if is_dir:
        return 'directory', None
    if any(part.casefold() in EXCLUDED_DIRECTORIES for part in parts[:-1]):
        return 'excluded_third_party_directory', None
    basename = parts[-1]
    folded = basename.casefold()
    if folded.endswith('.min.js'):
        return 'excluded_minified_javascript', None
    if folded.endswith(SOURCE_SUFFIXES):
        return 'selected_source', None
    meta = _META.fullmatch(basename)
    if meta:
        return 'metadata_text', 'readme' if meta.group(1).casefold() == 'readme' else 'license'
    return 'not_supported_source_suffix', None


def read_source_archive(path):
    """返回prefix（含/）、selected[path]=bytes、inventory列表及独立metadata字典。

    全部归档成员须在同一根前缀下。inventory内唯一的'.'表示显式根目录项，
    不会进入selected；其余path均已移除共同根前缀。metadata保留UTF-8文本及
    原字节摘要；非UTF-8材料明确text=None，不用替换字符伪造原文。空源码仍
    进入selected，后续调用方不得为0字节依赖构造行号用例。
    """
    try:
        with Path(path).open('rb') as stream:
            raw = stream.read(MAX_ARCHIVE_BYTES + 1)
    except OSError as error:
        raise SourceArchiveError('ARCHIVE_READ_FAILED') from error
    _require(len(raw) <= MAX_ARCHIVE_BYTES, 'ARCHIVE_SIZE_LIMIT')
    try:
        with zipfile.ZipFile(io.BytesIO(raw)) as archive:
            infos = archive.infolist()
            _require(0 < len(infos) <= MAX_MEMBERS, 'ARCHIVE_MEMBER_COUNT')
            records, seen, files, root, declared_total = [], set(), set(), None, 0
            for info in infos:
                parts, is_dir = _name(info)
                if root is None:
                    root = parts[0]
                _require(parts[0] == root and (is_dir or len(parts) >= 2), 'ARCHIVE_COMMON_ROOT')
                canonical = '/'.join(parts)
                folded = canonical.casefold()
                _require(folded not in seen, 'MEMBER_DUPLICATE_CASEFOLD')
                seen.add(folded)
                if not is_dir:
                    files.add(folded)
                _require(0 <= info.file_size <= MAX_MEMBER_BYTES, 'MEMBER_SIZE_LIMIT')
                declared_total += info.file_size
                _require(declared_total <= MAX_TOTAL_BYTES, 'ARCHIVE_TOTAL_SIZE_LIMIT')
                records.append((info, parts, is_dir))
            # 先核完整名称集合，拒绝无论排列先后都把普通文件当父目录的归档。
            for _, parts, _ in records:
                _require(not any('/'.join(parts[:i]).casefold() in files
                                 for i in range(1, len(parts))), 'MEMBER_FILE_AS_DIRECTORY')
            selected, inventory, metadata, selected_bytes, actual_total = {}, [], {}, 0, 0
            for info, parts, is_dir in records:
                relative = '/'.join(parts[1:]) or '.'
                reason, role = _selection(parts[1:], is_dir)
                digest, chunks, actual = hashlib.sha256(), [], 0
                with archive.open(info, 'r') as member:
                    while True:
                        chunk = member.read(CHUNK_BYTES)
                        if not chunk:
                            break
                        actual += len(chunk)
                        actual_total += len(chunk)
                        _require(actual <= MAX_MEMBER_BYTES and actual <= info.file_size, 'MEMBER_SIZE_LIMIT')
                        _require(actual_total <= MAX_TOTAL_BYTES, 'ARCHIVE_TOTAL_SIZE_LIMIT')
                        digest.update(chunk)
                        # 未选文件只流式求摘要，不为图片/第三方代码保留解压完整副本。
                        if reason in ('selected_source', 'metadata_text'):
                            chunks.append(chunk)
                _require(actual == info.file_size, 'MEMBER_SIZE_MISMATCH')
                row = {'path': relative, 'kind': 'directory' if is_dir else 'file',
                       'bytes': actual, 'sha256': digest.hexdigest(), 'reason': reason}
                inventory.append(row)
                if reason == 'selected_source':
                    selected_bytes += actual
                    _require(len(selected) < MAX_SELECTED_FILES, 'SELECTED_FILE_COUNT_LIMIT')
                    _require(selected_bytes <= MAX_SELECTED_BYTES, 'SELECTED_SIZE_LIMIT')
                    selected[relative] = b''.join(chunks)
                elif reason == 'metadata_text':
                    body = b''.join(chunks)
                    try:
                        text, encoding = body.decode('utf-8-sig'), 'utf-8-sig'
                    except UnicodeDecodeError:
                        text, encoding = None, 'not_utf8'
                    metadata[relative] = {'role': role, 'text': text, 'encoding': encoding,
                                          'bytes': actual, 'sha256': digest.hexdigest()}
            return {'prefix': root + '/', 'selected': dict(sorted(selected.items())),
                    'inventory': sorted(inventory, key=lambda row: row['path']),
                    'metadata': dict(sorted(metadata.items()))}
    except SourceArchiveError:
        raise
    except (zipfile.BadZipFile, RuntimeError, OSError, EOFError, ValueError, NotImplementedError) as error:
        raise SourceArchiveError('ARCHIVE_INVALID') from error
