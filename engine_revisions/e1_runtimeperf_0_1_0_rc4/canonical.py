"""Bounded se-canonical-json/1 codec. No schema, file, process or network access."""

import hashlib
import json
import re
from typing import Any

from .errors import ErrorCode as E, fail
from .versions import (
    MAX_CONTROL_BYTES, MAX_DEPTH, MAX_MANIFEST_BYTES, MAX_SAFE_INTEGER,
    MAX_TEXT_BYTES,
)


_SURROGATE = re.compile(r"[\ud800-\udfff]")


def _string(value: str, path: str) -> None:
    # Identical scalar/byte checks, using a bounded C scan rather than a Python
    # generator frame for every character of every field/key and schema.
    if _SURROGATE.search(value) is not None:
        fail(E.SCHEMA_INVALID, path, "invalid Unicode scalar")
    if len(value.encode("utf-8")) > MAX_TEXT_BYTES:
        fail(E.BUDGET_LIMIT, path, "text byte limit")


def _walk(value: Any, depth: int = 0, path: str = "$") -> None:
    if depth > MAX_DEPTH:
        fail(E.BUDGET_LIMIT, path, "nesting limit")
    t = type(value)
    if value is None or t is bool:
        return
    if t is int:
        if abs(value) > MAX_SAFE_INTEGER:
            fail(E.SCHEMA_INVALID, path, "unsafe integer")
    elif t is str:
        _string(value, path)
    elif t is list:
        if len(value) > 100_000:
            fail(E.BUDGET_LIMIT, path, "array item limit")
        for i, child in enumerate(value):
            _walk(child, depth + 1, f"{path}[{i}]")
    elif t is dict:
        if len(value) > 256:
            fail(E.BUDGET_LIMIT, path, "object member limit")
        for member_index, (key, child) in enumerate(value.items()):
            if type(key) is not str:
                fail(E.SCHEMA_INVALID, path, "non-string object key")
            _string(key, path)
            _walk(child, depth + 1, f"{path}.member[{member_index}]")
    else:
        fail(E.SCHEMA_INVALID, path, "non-JSON type or float")


def canonical_bytes(value: Any, *, max_bytes: int = MAX_MANIFEST_BYTES) -> bytes:
    """Encode only the closed JSON value domain, without normalization or LF."""
    if type(max_bytes) is not int or not 1 <= max_bytes <= MAX_MANIFEST_BYTES:
        fail(E.SCHEMA_INVALID, "$", "invalid codec byte bound")
    _walk(value)
    data = json.dumps(
        value, ensure_ascii=False, sort_keys=True, separators=(",", ":"),
        allow_nan=False,
    ).encode("utf-8")
    if len(data) > max_bytes:
        fail(E.BUDGET_LIMIT, "$", "encoded byte limit")
    return data


def _preflight(data: bytes) -> None:
    # Bound recursion before calling json.loads, including malicious nested arrays.
    quoted = False
    escaped = False
    depth = 0
    for byte in data:
        if quoted:
            if escaped:
                escaped = False
            elif byte == 92:
                escaped = True
            elif byte == 34:
                quoted = False
        elif byte == 34:
            quoted = True
        elif byte in (91, 123):
            depth += 1
            if depth > MAX_DEPTH:
                fail(E.BUDGET_LIMIT, "$", "nesting limit")
        elif byte in (93, 125):
            depth -= 1
            if depth < 0:
                fail(E.SCHEMA_INVALID, "$", "unbalanced JSON")


def _pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            fail(E.SCHEMA_INVALID, "$", "duplicate object key")
        out[key] = value
    return out


def _integer(token: str) -> int:
    if token == "-0" or len(token.lstrip("-")) > 16:
        fail(E.SCHEMA_INVALID, "$", "invalid integer representation")
    value = int(token)
    if abs(value) > MAX_SAFE_INTEGER:
        fail(E.SCHEMA_INVALID, "$", "unsafe integer")
    return value


def _not_number(_: str) -> Any:
    fail(E.SCHEMA_INVALID, "$", "floats and non-finite values forbidden")


def loads_canonical(data: bytes, *, max_bytes: int = MAX_CONTROL_BYTES) -> Any:
    if type(max_bytes) is not int or not 1 <= max_bytes <= MAX_MANIFEST_BYTES:
        fail(E.SCHEMA_INVALID, "$", "invalid codec byte bound")
    if type(data) is not bytes:
        fail(E.SCHEMA_INVALID, "$", "input must be bytes")
    if len(data) > max_bytes:
        fail(E.BUDGET_LIMIT, "$", "input byte limit")
    if data.startswith(b"\xef\xbb\xbf"):
        fail(E.SCHEMA_INVALID, "$", "control JSON BOM forbidden")
    _preflight(data)
    try:
        text = data.decode("utf-8", errors="strict")
        value = json.loads(
            text, object_pairs_hook=_pairs, parse_int=_integer,
            parse_float=_not_number, parse_constant=_not_number,
        )
    except (UnicodeError, json.JSONDecodeError, RecursionError):
        fail(E.SCHEMA_INVALID, "$", "invalid UTF-8 JSON")
    if canonical_bytes(value, max_bytes=max_bytes) != data:
        fail(E.SCHEMA_INVALID, "$", "non-canonical byte representation")
    return value


def sha256_bytes(data: bytes) -> str:
    if type(data) is not bytes:
        fail(E.SCHEMA_INVALID, "$", "digest input must be bytes")
    return hashlib.sha256(data).hexdigest()


def object_digest(value: Any) -> str:
    return sha256_bytes(canonical_bytes(value))
