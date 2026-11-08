# 仅从本包固定摘要读取本地schema；不联网取ref、不按未知字段自动发现新协议，也不隐式强转类型。
"""Explicit local schema access and a closed Draft-2020-12 subset evaluator.

No remote $ref, schema auto-discovery, import-time reads, or implicit coercion.
Unimplemented tasks have no registered payload schema. Callers must pin the
whole public package identity externally; the index also pins each schema.
"""

import copy
from functools import lru_cache
from pathlib import Path
import re
from typing import Any

from .bindings import ValidatedRecord, freeze_validated
from .canonical import canonical_bytes, loads_canonical, sha256_bytes
from .errors import ErrorCode as E, ProtocolError, fail
from .versions import (
    MAX_CONTROL_BYTES, MAX_MANIFEST_BYTES, PACKAGE_VERSION, PROTOCOL_VERSION,
    SCHEMA_INDEX_SHA256,
)

_KEYWORDS = frozenset((
    "$schema", "$id", "$defs", "$ref", "title", "description", "type", "const",
    "enum", "properties", "required", "additionalProperties", "items",
    "minItems", "maxItems", "uniqueItems", "minimum", "maximum", "minLength",
    "maxLength", "pattern", "oneOf", "anyOf", "allOf",
))


# JSON布尔和整数严格区分，不能沿用Python的True等于1来满足const／enum。
def _eq(a: Any, b: Any) -> bool:
    # JSON boolean and integer must not compare equal through Python's True == 1.
    return type(a) is type(b) and a == b


def _type(value: Any, name: str) -> bool:
    return {
        "null": value is None, "boolean": type(value) is bool,
        "integer": type(value) is int, "string": type(value) is str,
        "array": type(value) is list, "object": type(value) is dict,
    }.get(name, False)


# 实现明确登记的JSON Schema子集，未知词汇和远程ref直接拒绝；oneOf要求恰好一个分支匹配。
def _validate(node: dict[str, Any], value: Any, definitions: dict[str, Any], path: str) -> None:
    if set(node) - _KEYWORDS:
        fail(E.VERSION_UNSUPPORTED, path, "unsupported schema vocabulary")
    if "$ref" in node:
        target = node["$ref"]
        if not target.startswith("#/$defs/") or target[8:] not in definitions:
            fail(E.VERSION_UNSUPPORTED, path, "unknown or remote schema reference")
        _validate(definitions[target[8:]], value, definitions, path)
    for combinator in ("oneOf", "anyOf"):
        if combinator in node:
            matches = 0
            for branch in node[combinator]:
                try:
                    _validate(branch, value, definitions, path)
                except ProtocolError as exc:
                    if exc.code != E.SCHEMA_INVALID:
                        raise
                else:
                    matches += 1
            if matches == 0 or (combinator == "oneOf" and matches != 1):
                fail(E.SCHEMA_INVALID, path, "schema union mismatch")
    for branch in node.get("allOf", []):
        _validate(branch, value, definitions, path)
    if "type" in node:
        names = node["type"] if type(node["type"]) is list else [node["type"]]
        if not any(_type(value, name) for name in names):
            fail(E.SCHEMA_INVALID, path, "strict JSON type mismatch")
    if "const" in node and not _eq(value, node["const"]):
        fail(E.SCHEMA_INVALID, path, "constant mismatch")
    if "enum" in node and not any(_eq(value, item) for item in node["enum"]):
        fail(E.SCHEMA_INVALID, path, "enum mismatch")
    if type(value) is dict:
        props = node.get("properties", {})
        if any(key not in value for key in node.get("required", [])):
            fail(E.SCHEMA_INVALID, path, "required field missing")
        if node.get("additionalProperties") is False and set(value) - set(props):
            fail(E.SCHEMA_INVALID, path, "unknown field")
        for key in value.keys() & props.keys():
            _validate(props[key], value[key], definitions, f"{path}.{key}")
    if type(value) is list:
        if len(value) < node.get("minItems", 0) or len(value) > node.get("maxItems", 100_000):
            fail(E.SCHEMA_INVALID, path, "array length mismatch")
        if node.get("uniqueItems"):
            encoded = [canonical_bytes(item) for item in value]
            if len(encoded) != len(set(encoded)):
                fail(E.SCHEMA_INVALID, path, "duplicate array item")
        if "items" in node:
            for i, item in enumerate(value):
                _validate(node["items"], item, definitions, f"{path}[{i}]")
    if type(value) is int:
        if value < node.get("minimum", -9_007_199_254_740_991) or value > node.get("maximum", 9_007_199_254_740_991):
            fail(E.SCHEMA_INVALID, path, "integer range mismatch")
    if type(value) is str:
        if len(value) < node.get("minLength", 0) or len(value) > node.get("maxLength", 16_384):
            fail(E.SCHEMA_INVALID, path, "string length mismatch")
        if "pattern" in node and re.search(node["pattern"], value) is None:
            fail(E.SCHEMA_INVALID, path, "string pattern mismatch")


# 按调用者上限多读一个字节检测超限，读取失败保留输入不可用，不启用替代schema。
def _read_schema_file(path: Path, limit: int) -> bytes:
    try:
        with path.open("rb") as source:
            data = source.read(limit + 1)
    except OSError:
        fail(E.INPUT_UNAVAILABLE, "$schema", "public schema member unavailable")
    if len(data) > limit:
        fail(E.BUDGET_LIMIT, "$schema", "schema file byte limit")
    return data


# 首次显式使用核包内index与definitions原字节并缓存，既不在import时读文件，也不自动热更新。
@lru_cache(maxsize=1)
def _registry() -> tuple[dict[str, Any], dict[str, Any]]:
    # First explicit use captures this exact package's immutable schema snapshot.
    # No import-time read or hot reload following another window's modifications.
    root = Path(__file__).with_name("schemas")
    index_bytes = _read_schema_file(root / "index.json", MAX_CONTROL_BYTES)
    if sha256_bytes(index_bytes) != SCHEMA_INDEX_SHA256:
        fail(E.ARTIFACT_INTEGRITY, "$schema_index", "schema index differs from package pin")
    index = loads_canonical(index_bytes, max_bytes=MAX_CONTROL_BYTES)
    if type(index) is not dict or set(index) != {"format", "package_version", "protocol_version", "bundle", "schemas"}:
        fail(E.VERSION_UNSUPPORTED, "$schema_index", "registry shape")
    if index["format"] != "se-schema-index/1" or index["package_version"] != PACKAGE_VERSION or index["protocol_version"] != PROTOCOL_VERSION:
        fail(E.VERSION_UNSUPPORTED, "$schema_index", "registry version")
    descriptor = index["bundle"]
    if type(descriptor) is not dict or set(descriptor) != {"file", "bytes", "sha256"} or descriptor["file"] != "definitions.json":
        fail(E.VERSION_UNSUPPORTED, "$schema_index", "registry member")
    data = _read_schema_file(root / "definitions.json", MAX_MANIFEST_BYTES)
    if len(data) != descriptor["bytes"] or sha256_bytes(data) != descriptor["sha256"]:
        fail(E.ARTIFACT_INTEGRITY, "$schema_bundle", "schema bytes differ")
    bundle = loads_canonical(data, max_bytes=MAX_MANIFEST_BYTES)
    return index, bundle


def schema_catalog() -> dict[str, dict[str, str]]:
    index, _ = _registry()
    return copy.deepcopy(index["schemas"])


# 返回已核定义和独立拷贝的defs；调用者不能通过修改返回值污染缓存。
def schema_document(schema_id: str) -> dict[str, Any]:
    index, bundle = _registry()
    if schema_id not in index["schemas"]:
        fail(E.VERSION_UNSUPPORTED, "$schema", "schema not registered")
    entry = index["schemas"][schema_id]
    definition = bundle["$defs"][entry["definition"]]
    if sha256_bytes(canonical_bytes(definition)) != entry["sha256"]:
        fail(E.ARTIFACT_INTEGRITY, "$schema", "definition digest mismatch")
    return {
        "$schema": bundle["$schema"], "$id": bundle["$id"] + ":" + entry["definition"],
        "$ref": "#/$defs/" + entry["definition"], "$defs": copy.deepcopy(bundle["$defs"]),
    }


# 限制规范字节大小后按固定定义验证，再冻结私有副本；不存在未知schema的兼容回退。
def validate(schema_id: str, value: dict[str, Any]) -> ValidatedRecord:
    # Freeze a private validated copy. There is no fallback for missing definitions.
    canonical_bytes(value, max_bytes=_byte_limit(schema_id))
    if type(value) is not dict:
        fail(E.SCHEMA_INVALID, "$", "record must be an object")
    if "protocol_version" in value and value["protocol_version"] != PROTOCOL_VERSION:
        fail(E.VERSION_UNSUPPORTED, "$.protocol_version", "unsupported protocol")
    index, bundle = _registry()
    if schema_id not in index["schemas"]:
        fail(E.VERSION_UNSUPPORTED, "$schema", "schema not registered")
    entry = index["schemas"][schema_id]
    definition = bundle["$defs"][entry["definition"]]
    if sha256_bytes(canonical_bytes(definition)) != entry["sha256"]:
        fail(E.ARTIFACT_INTEGRITY, "$schema", "definition digest mismatch")
    _validate(definition, value, bundle["$defs"], "$")
    return freeze_validated(schema_id, value)


def _byte_limit(schema_id: str) -> int:
    return MAX_MANIFEST_BYTES if schema_id in (
        "se.analysis_manifest/1", "se.source_inventory/1", "se.directory_index/1",
        "se.coverage/1", "se.result_envelope/1", "se.checkpoint/1",
    ) else MAX_CONTROL_BYTES


# 解码上限取调用者与schema预算较小值，随后沿同一严格验证路径处理。
def decode(schema_id: str, data: bytes, *, max_bytes: int = MAX_CONTROL_BYTES) -> ValidatedRecord:
    return validate(schema_id, loads_canonical(data, max_bytes=min(max_bytes, _byte_limit(schema_id))))
