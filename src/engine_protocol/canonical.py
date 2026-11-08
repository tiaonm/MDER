# 规范JSON编码器：闭合值域、大小与深度预算；不读取schema／文件，也不执行目标代码。
"""Bounded se-canonical-json/1 codec. No schema, file, process or network access."""

import hashlib
import json
from typing import Any

from .errors import ErrorCode as E, fail
from .versions import (
    MAX_CONTROL_BYTES, MAX_DEPTH, MAX_MANIFEST_BYTES, MAX_SAFE_INTEGER,
    MAX_TEXT_BYTES,
)


# 拒绝Unicode代理码点，并按UTF-8字节而非字符数量限制文本。
def _string(value: str, path: str) -> None:
    if any(0xD800 <= ord(c) <= 0xDFFF for c in value):
        fail(E.SCHEMA_INVALID, path, "invalid Unicode scalar")
    if len(value.encode("utf-8")) > MAX_TEXT_BYTES:
        fail(E.BUDGET_LIMIT, path, "text byte limit")


# 只允许None、精确bool／安全int／str／list／dict；浮点、子类和任意对象不得隐式转换。
# 错误路径用成员序号，不复制可能含秘密的实际键或值。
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


# 先核闭合值域，再排序键、紧凑编码；不加换行，不做Unicode归一化，返回字节用于身份。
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


# 在json.loads前按引号／转义状态计嵌套，防止过深结构先耗尽解析器递归；最终语法仍由JSON解析核对。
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


# 拒绝重复对象键，不允许后一个值静默覆盖前一个、造成不同消费者理解不一致。
def _pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            fail(E.SCHEMA_INVALID, "$", "duplicate object key")
        out[key] = value
    return out


# 原流里拒绝-0、超长及越过安全整数域的数字，不因Python整数可用而放宽协议。
def _integer(token: str) -> int:
    if token == "-0" or len(token.lstrip("-")) > 16:
        fail(E.SCHEMA_INVALID, "$", "invalid integer representation")
    value = int(token)
    if abs(value) > MAX_SAFE_INTEGER:
        fail(E.SCHEMA_INVALID, "$", "unsafe integer")
    return value


# JSON浮点和NaN／Infinity统一拒绝，不用零或字符串替代。
def _not_number(_: str) -> Any:
    fail(E.SCHEMA_INVALID, "$", "floats and non-finite values forbidden")


# 只接有界UTF-8 bytes且禁止BOM；解析后重新编码须与原流逐字节相等。
# 因此空白、非规范转义或键顺序不同都不会被默默规范化后冒充原身份。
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


# 摘要入口只接bytes，避免调用方误把文本对象当已经固定的编码字节。
def sha256_bytes(data: bytes) -> str:
    if type(data) is not bytes:
        fail(E.SCHEMA_INVALID, "$", "digest input must be bytes")
    return hashlib.sha256(data).hexdigest()


# 对象身份统一对canonical_bytes做SHA256，不依赖repr或普通JSON默认空格。
def object_digest(value: Any) -> str:
    return sha256_bytes(canonical_bytes(value))
