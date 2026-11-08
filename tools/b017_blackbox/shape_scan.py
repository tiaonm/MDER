"""Offline package shape inventory. No secret-value access or export permission.

Matches are locations, never snippets or hashes of suspected secret values.
Every match still requires a separate, source-bound explanation.
"""
from __future__ import annotations

from collections import Counter
import hashlib
from io import BytesIO
from pathlib import Path, PurePosixPath
import re
import stat
import time
import zipfile

MAX_ARCHIVE_BYTES = 16 * 1024 * 1024
MAX_EXPANDED_BYTES = 16 * 1024 * 1024
MAX_MEMBERS = 4096
MAX_MEMBER_BYTES = 4 * 1024 * 1024

PATTERNS = (
    ("lowercase_hex_64", re.compile(rb"(?<![0-9A-Fa-f])[0-9a-f]{64}(?![0-9A-Fa-f])")),
    ("cookie_assignment", re.compile(rb"(?i)(?<![a-z0-9_])(?:set[-_]cookie|cookie)\s*[\"']?\s*[:=]\s*[^\r\n]{1,4096}")),
    ("d8sid_assignment", re.compile(rb"(?i)\bD8SID\s*=\s*[A-Za-z0-9._~-]+")),
    ("secret_key_value", re.compile(rb"(?i)(?<![a-z0-9_])(?:password|passwd|secret)\s*[\"']?\s*[:=]\s*(?:[\"'][^\"'\r\n]+[\"']|[^,\s;}\r\n]+)")),
    ("long_base64", re.compile(rb"(?<![A-Za-z0-9+/_-])[A-Za-z0-9+/_-]{41,}={0,2}(?![A-Za-z0-9+/_=-])")),
    ("authorization_credential", re.compile(rb"(?i)\bauthorization\s*[\"']?\s*[:=]\s*[\"']?\s*(?:bearer|basic)\s+[^\s\"',;}]+")),
    ("private_key_marker", re.compile(rb"-----BEGIN (?:OPENSSH |RSA |EC |DSA )?PRIVATE KEY-----")),
)


class ShapeScanError(ValueError):
    pass


def scan_public_zip(path):
    """Inspect every member and text-bearing ZIP metadata; never publish a ZIP."""
    path = Path(path)
    if path.is_symlink() or path.stat().st_size > MAX_ARCHIVE_BYTES:
        raise ShapeScanError("archive_path_or_size_denied")
    raw_archive = path.read_bytes()
    if len(raw_archive) > MAX_ARCHIVE_BYTES:
        raise ShapeScanError("archive_size_limit")
    started = time.monotonic()
    findings, expanded = [], 0

    def inspect_bytes(raw, member_index, location):
        for kind, pattern in PATTERNS:
            if time.monotonic() - started > 300:
                raise ShapeScanError("shape_scan_deadline")
            for match in pattern.finditer(raw):
                findings.append({"member_index": member_index, "location": location,
                                 "kind": kind, "byte_offset": match.start(),
                                 "byte_length": match.end() - match.start()})

    try:
        # Also inspect the actual container bytes: local-header extra fields,
        # prefix and trailer bytes are not all exposed by ZipInfo.extra.
        inspect_bytes(raw_archive, None, "archive_raw_bytes")
        with zipfile.ZipFile(BytesIO(raw_archive)) as archive:
            members = archive.infolist()
            if not 1 <= len(members) <= MAX_MEMBERS:
                raise ShapeScanError("archive_member_count_limit")
            inspect_bytes(archive.comment, None, "archive_comment")
            seen = set()
            for index, info in enumerate(members):
                name = info.filename
                normal = name.rstrip("/") if info.is_dir() else name
                parts = PurePosixPath(normal).parts
                if (info.orig_filename != name or not normal or normal.startswith("/") or "\\" in normal or ":" in normal
                        or any(ord(c) < 32 for c in normal)
                        or any(p in {"", ".", ".."} for p in normal.split("/"))
                        or any(p.endswith((" ", ".")) for p in parts)
                        or normal.casefold() in seen
                        or stat.S_ISLNK(info.external_attr >> 16)
                        or info.flag_bits & 1):
                    raise ShapeScanError("unsafe_or_ambiguous_archive_member")
                seen.add(normal.casefold())
                if info.file_size > MAX_MEMBER_BYTES:
                    raise ShapeScanError("archive_member_size_limit")
                expanded += info.file_size
                if expanded > MAX_EXPANDED_BYTES:
                    raise ShapeScanError("expanded_archive_size_limit")
                inspect_bytes(name.encode("utf-8"), index, "member_name")
                inspect_bytes(info.comment, index, "member_comment")
                inspect_bytes(info.extra, index, "member_extra")
                body = archive.read(info)
                if len(body) != info.file_size:
                    raise ShapeScanError("archive_member_length_mismatch")
                inspect_bytes(body, index, "member_body")
    except (zipfile.BadZipFile, RuntimeError, NotImplementedError, EOFError):
        raise ShapeScanError("archive_read_failed") from None

    return {"schema": "b017-package-shape-scan/v1",
            "archive_sha256": hashlib.sha256(raw_archive).hexdigest(),
            "archive_bytes_scanned": len(raw_archive),
            "members_scanned": len(members), "expanded_bytes_scanned": expanded,
            "metadata_scanned": ["archive_raw_bytes", "archive_comment", "member_name", "member_comment", "member_extra"],
            "shape_categories": [kind for kind, _ in PATTERNS],
            "shape_hits": findings, "shape_hit_counts": dict(Counter(item["kind"] for item in findings)),
            "status": "requires_provenance_review" if findings else "shape_scan_complete",
            "raw_secret_value_comparison_performed": False,
            "export_authorized": False,
            "elapsed_seconds": round(time.monotonic() - started, 6)}
