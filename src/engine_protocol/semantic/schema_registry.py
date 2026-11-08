# 固定本地B2 schema及受限B1委托；未知schema、远程ref和运行时注册都不隐式启用。
"""Closed local B2 schemas. No registration, remote resolver or import-time I/O."""

from copy import deepcopy
from functools import lru_cache
from pathlib import Path
import re

from .. import versions as b1_versions
from ..schema_registry import validate as b1_validate
from ..references import utc_time
from ..sources import validate_path
from ..errors import ProtocolError as B1ProtocolError
from .versions import (SCHEMA_IDS, SCHEMA_INDEX_SHA256, COMPONENT_VERSION,
                       PROTOCOL_VERSION, B1_PACKAGE_VERSION, B1_PROTOCOL_VERSION,
                       B1_SCHEMA_INDEX_SHA256, MAX_CONTROL_BYTES)
from .records import SemanticRecord, canonical, parse, digest, sha256_bytes
from .errors import SemanticErrorCode as E, SemanticProtocolError, fail, from_b1

_FOREIGN = frozenset(("se.object_ref/1", "se.artifact_ref/1", "se.content_ref/1",
                      "se.source_span/1", "se.diagnostic_anchor/1"))
_KEYWORDS = frozenset(("$schema", "$id", "$defs", "$ref", "title", "description",
                       "type", "const", "enum", "properties", "required",
                       "additionalProperties", "items", "minItems", "maxItems",
                       "uniqueItems", "minimum", "maximum", "minLength", "maxLength",
                       "pattern", "oneOf", "x-set-order", "x-format"))


def _read(path: Path, limit: int) -> bytes:
    try:
        with path.open("rb") as stream:
            data = stream.read(limit + 1)
    except OSError as error:
        raise SemanticProtocolError(E.INPUT_UNAVAILABLE, "$schema", "schema member unavailable") from error
    if len(data) > limit:
        fail(E.BUDGET_LIMIT, "$schema", "schema member too large")
    return data


# 首次使用核整个本地catalog与definitions摘要和逐定义身份后缓存，不热载入任意外部定义。
@lru_cache(maxsize=1)
def _registry() -> tuple[dict, dict]:
    base = Path(__file__).with_name("schemas")
    raw = _read(base / "index.json", MAX_CONTROL_BYTES)
    if sha256_bytes(raw) != SCHEMA_INDEX_SHA256:
        fail(E.ARTIFACT_INTEGRITY, "$schema_index", "index differs from package pin")
    index = parse(raw)
    if (type(index) is not dict or set(index) != {"format", "component_version", "protocol_version", "bundle", "schemas"}
            or index["format"] != "se-semantic-schema-index/1"
            or index["component_version"] != COMPONENT_VERSION
            or index["protocol_version"] != PROTOCOL_VERSION
            or tuple(sorted(index["schemas"])) != SCHEMA_IDS):
        fail(E.VERSION_UNSUPPORTED, "$schema_index", "unsupported local catalog")
    member = index["bundle"]
    if type(member) is not dict or set(member) != {"file", "bytes", "sha256"} or member["file"] != "definitions.json":
        fail(E.VERSION_UNSUPPORTED, "$schema_bundle", "unexpected schema member")
    raw = _read(base / "definitions.json", 16_777_216)
    if len(raw) != member["bytes"] or sha256_bytes(raw) != member["sha256"]:
        fail(E.ARTIFACT_INTEGRITY, "$schema_bundle", "schema bytes differ")
    bundle = parse(raw, limit=16_777_216)
    for sid, entry in index["schemas"].items():
        if (type(entry) is not dict or set(entry) != {"definition", "sha256"}
                or entry["definition"] != sid or sid not in bundle["$defs"]
                or digest(bundle["$defs"][sid]) != entry["sha256"]):
            fail(E.ARTIFACT_INTEGRITY, "$schema_entry", "definition identity differs")
    return index, bundle


def _strict_eq(left: object, right: object) -> bool:
    return type(left) is type(right) and left == right


# 只委托允许的B1 schema，并同时核B1包／wire／index固定身份，不做宽松跨版本兼容。
def _foreign(sid: str, value: object) -> None:
    if (sid not in _FOREIGN or b1_versions.PACKAGE_VERSION != B1_PACKAGE_VERSION
            or b1_versions.PROTOCOL_VERSION != B1_PROTOCOL_VERSION
            or b1_versions.SCHEMA_INDEX_SHA256 != B1_SCHEMA_INDEX_SHA256):
        fail(E.VERSION_UNSUPPORTED, "$legacy", "unapproved legacy schema/version")
    try:
        b1_validate(sid, value)
    except B1ProtocolError as error:
        raise from_b1(error) from error


# 限定schema词汇、遍历深度及封闭union，布尔与整数严格区分，集合顺序和格式按显式扩展核。
def _node(node: dict, value: object, defs: dict, path: str, depth: int = 0) -> None:
    if depth > 128:
        fail(E.BUDGET_LIMIT, path, "schema traversal limit")
    if set(node) - _KEYWORDS:
        fail(E.VERSION_UNSUPPORTED, path, "unknown schema keyword")
    # Reject a nonmatching tagged arm before touching its foreign-version body.
    if type(value) is dict:
        for key, spec in node.get("properties", {}).items():
            if "const" in spec and (key not in value or not _strict_eq(value[key], spec["const"])):
                fail(E.SCHEMA_INVALID, path, "discriminator mismatch")
    if "$ref" in node:
        key = node["$ref"]
        token = key[8:] if key.startswith("#/$defs/") else ""
        decoded = token.replace("~1", "/").replace("~0", "~")
        if key.startswith("#/$defs/") and decoded.replace("~", "~0").replace("/", "~1") == token and decoded in defs:
            _node(defs[decoded], value, defs, path, depth + 1)
        elif key.startswith("urn:se:b1:"):
            _foreign(key[len("urn:se:b1:"):], value)
        else:
            fail(E.VERSION_UNSUPPORTED, path, "unknown/remote schema reference")
    if "oneOf" in node:
        matches = 0
        for branch in node["oneOf"]:
            try:
                _node(branch, value, defs, path, depth + 1)
            except SemanticProtocolError as error:
                if error.code != E.SCHEMA_INVALID:
                    raise
            else:
                matches += 1
        if matches != 1:
            fail(E.SCHEMA_INVALID, path, "closed union mismatch")
    if "type" in node:
        types = {"null": value is None, "boolean": type(value) is bool,
                 "integer": type(value) is int, "string": type(value) is str,
                 "array": type(value) is list, "object": type(value) is dict}
        if not types.get(node["type"], False):
            fail(E.SCHEMA_INVALID, path, "strict JSON type mismatch")
    if "const" in node and not _strict_eq(value, node["const"]):
        fail(E.SCHEMA_INVALID, path, "constant mismatch")
    if "enum" in node and not any(_strict_eq(value, v) for v in node["enum"]):
        fail(E.SCHEMA_INVALID, path, "enum mismatch")
    if type(value) is dict:
        props = node.get("properties", {})
        if any(k not in value for k in node.get("required", ())):
            fail(E.SCHEMA_INVALID, path, "required field absent")
        if node.get("additionalProperties") is False and set(value) - set(props):
            fail(E.SCHEMA_INVALID, path, "unexpected field")
        for key in value.keys() & props.keys():
            _node(props[key], value[key], defs, path + "." + key, depth + 1)
    elif type(value) is list:
        if not node.get("minItems", 0) <= len(value) <= node.get("maxItems", 100_000):
            fail(E.SCHEMA_INVALID, path, "array bound")
        encoded = [canonical(v) for v in value] if node.get("uniqueItems") or node.get("x-set-order") else []
        if node.get("uniqueItems") and len(set(encoded)) != len(encoded):
            fail(E.SCHEMA_INVALID, path, "duplicate set member")
        if node.get("x-set-order") and encoded != sorted(encoded):
            fail(E.SCHEMA_INVALID, path, "noncanonical set order")
        for item in value:
            if "items" in node:
                _node(node["items"], item, defs, path + "[]", depth + 1)
    elif type(value) is int:
        if not node.get("minimum", -9_007_199_254_740_991) <= value <= node.get("maximum", 9_007_199_254_740_991):
            fail(E.SCHEMA_INVALID, path, "integer bound")
    elif type(value) is str:
        if not node.get("minLength", 0) <= len(value) <= node.get("maxLength", 16_384):
            fail(E.SCHEMA_INVALID, path, "string bound")
        if "pattern" in node and re.fullmatch(node["pattern"], value) is None:
            fail(E.SCHEMA_INVALID, path, "string pattern")
        fmt = node.get("x-format")
        try:
            if fmt == "utc":
                utc_time(value)
            elif fmt == "relpath":
                validate_path(value)
            elif fmt == "version" and (value.lower() in ("latest", "main", "master") or "*" in value):
                fail(E.SCHEMA_INVALID, path, "exact version required")
        except B1ProtocolError as error:
            raise from_b1(error) from error


# 形状之外再核常量摘要、计数已知性、页元数据与Top原因，禁止局部字段互相矛盾。
def _relationships(value: object) -> None:
    if type(value) is list:
        for item in value:
            _relationships(item)
    elif type(value) is dict:
        if value.get("kind") == "float64" and set(value) == {"kind", "bits"}:
            if (int(value["bits"], 16) >> 52) & 0x7FF == 0x7FF:
                fail(E.SCHEMA_INVALID, "$number", "nonfinite float atom")
        if value.get("kind") == "string" and set(value) == {"kind", "utf8_bytes", "sha256", "text"} and value["text"] is not None:
            raw = value["text"].encode("utf-8")
            if len(raw) != value["utf8_bytes"] or sha256_bytes(raw) != value["sha256"]:
                fail(E.ARTIFACT_INTEGRITY, "$constant", "literal bytes differ")
        if set(value) == {"name", "used", "limit", "mode", "known"}:
            if value["known"] != (value["used"] is not None) or (value["used"] is not None and value["used"] > value["limit"]):
                fail(E.STATE_INVALID, "$counter", "counter knowledge/bound differs")
        schema = value.get("schema")
        if schema == "se.semantic_model_bundle/1":
            empty = not value["descriptor_refs"]
            if empty != (value["empty_reason"] == "explicit_no_external_models"):
                fail(E.MODEL_NOT_ALLOWED, "$model_bundle", "explicit empty model set required")
        if schema == "se.semantic_directory_member/1":
            if value["encoding"] == "canonical_json":
                if any(value[k] is not None for k in ("records", "first_id", "last_id")):
                    fail(E.SCHEMA_INVALID, "$member", "JSON member has page metadata")
            elif value["records"] is None or ((value["records"] == 0) != (value["first_id"] is None and value["last_id"] is None)):
                fail(E.SCHEMA_INVALID, "$member", "JSONL record bounds differ")
        if schema == "se.semantic_solve_group_record/1" and value["rounds_completed"] > value["rounds_started"]:
            fail(E.STATE_INVALID, "$rounds", "completed exceeds started")
        if schema == "se.semantic_summary_record/1" and "overflow" in value["context_key"] and value["context_key"] != ["overflow"]:
            fail(E.SCHEMA_INVALID, "$context", "overflow is one of eight slots")
        if schema == "se.semantic_value/1":
            top = any(value[k]["kind"] == "top" for k in ("sources", "points_to", "function_refs")) or value["constants"] is None
            if top and not value["unknown_reasons"]:
                fail(E.STATE_INVALID, "$value", "Top needs precision reason")
        for item in value.values():
            _relationships(item)


def schema_catalog() -> tuple[str, ...]:
    return tuple(sorted(_registry()[0]["schemas"]))


# 只返回固定catalog内定义的规范字节，defs深拷贝避免修改注册缓存。
def schema_document(schema_id: str) -> bytes:
    _, bundle = _registry()
    if schema_id not in SCHEMA_IDS:
        fail(E.VERSION_UNSUPPORTED, "$schema", "unknown semantic schema")
    token = schema_id.replace("~", "~0").replace("/", "~1")
    return canonical({"$schema": bundle["$schema"], "$id": bundle["$id"] + ":" + schema_id,
                      "$ref": "#/$defs/" + token, "$defs": deepcopy(bundle["$defs"])})


# 支持定义同样先限制规范字节，再核结构与关系，不因为非顶层schema跳过语义约束。
def validate_support(name: str, value: object) -> None:
    canonical(value)
    _, bundle = _registry()
    if name not in bundle["$defs"]:
        fail(E.VERSION_UNSUPPORTED, "$schema", "unknown support definition")
    _node(bundle["$defs"][name], value, bundle["$defs"], "$")
    _relationships(value)


# 固定wire和schema验证成功才建立不可变记录；缺版本注册不走回退。
def validate(schema_id: str, value: object) -> SemanticRecord:
    canonical(value)
    if type(value) is not dict:
        fail(E.SCHEMA_INVALID, "$", "wire object required")
    if value.get("protocol_version") not in (None, PROTOCOL_VERSION):
        fail(E.VERSION_UNSUPPORTED, "$.protocol_version", "unsupported semantic wire")
    if schema_id not in SCHEMA_IDS:
        fail(E.VERSION_UNSUPPORTED, "$schema", "unknown semantic task/schema")
    validate_support(schema_id, value)
    return SemanticRecord(schema_id, value, digest(value))


def decode(schema_id: str, data: bytes) -> SemanticRecord:
    return validate(schema_id, parse(data))
