# OpenAPI 3.0.3封闭响应子集：解析与编译先拒绝不支持语义，再比较已有响应，不发HTTP或补默认值。
"""Bounded, observation-only OpenAPI 3.0.3 response profile.

No HTTP, reference fetching, request validation, schema execution or defaults.
Compilation rejects unsupported response semantics before any response is read.
This is a closed response subset, not a complete OpenAPI conformance validator.
"""
from __future__ import annotations

import copy
import json
import math
import re
from decimal import Decimal, DecimalException

import yaml
from yaml.events import AliasEvent, MappingStartEvent, ScalarEvent, SequenceStartEvent


PROFILE = "d4-openapi-response-v1"
MAX_BYTES = 2 * 1024 * 1024
MAX_DOCUMENT_BYTES = 4 * 1024 * 1024
MAX_DEPTH = 32
MAX_SCHEMA_NODES = 4096
MAX_DOCUMENT_NODES = 100000
MAX_ISSUES = 128
OBSERVATIONS = ("观察一致", "观察不一致", "错误", "未执行")
ANNOTATIONS = frozenset({"title", "description", "example", "default", "deprecated"})
_TYPES = frozenset({"object", "array", "string", "integer", "number", "boolean"})
_BOOLS = frozenset({"nullable", "readOnly", "writeOnly"})
_NUMBERS = frozenset({"minimum", "maximum"})
_EXCLUSIVE = frozenset({"exclusiveMinimum", "exclusiveMaximum"})
_COUNTS = frozenset({"minLength", "maxLength", "minItems", "maxItems", "minProperties", "maxProperties"})
_KEYWORDS = ANNOTATIONS | _BOOLS | _NUMBERS | _EXCLUSIVE | _COUNTS | frozenset({
    "type", "properties", "required", "items", "additionalProperties", "enum", "$ref",
})
_JSON_TAGS = frozenset("tag:yaml.org,2002:" + name for name in ("map", "seq", "str", "null", "bool", "int", "float"))
_STATUS = re.compile(r"(?:[1-5][0-9]{2}|[1-5]XX|default)\Z")
_REF = re.compile(r"#/components/schemas/((?:[^/~]|~[01])+)\Z")
_JSON_MEDIA = re.compile(r"application/(?:json|[a-z0-9!#$&^_.+-]+\+json)\Z")


class OpenAPIProfileError(ValueError):
    def __init__(self, code: str, location: str = "", detail: str = ""):
        self.code, self.location, self.detail = code, location, detail
        super().__init__(": ".join(part for part in (code, location, detail) if part))


def _fail(code, location="", detail=""):
    raise OpenAPIProfileError(code, location, detail)


def _pointer(path, token):
    return path + "/" + str(token).replace("~", "~0").replace("/", "~1")


def _number(value):
    return (type(value) is int or type(value) is float and math.isfinite(value)
            or type(value) is Decimal and value.is_finite())


# 展开计数、活动节点环检测及深度限制同时执行，重复引用也消耗预算。
def _bounded_json(value, *, max_depth=MAX_DEPTH, decimal_values=False):
    """Check actual expanded graph size as well as cycles, not just unique nodes."""
    active, count = set(), 0

    def visit(item, depth, path):
        nonlocal count
        count += 1
        if count > MAX_DOCUMENT_NODES:
            _fail("DOCUMENT_NODE_LIMIT", path)
        if depth > max_depth:
            _fail("DOCUMENT_DEPTH_LIMIT", path)
        if item is None or type(item) in (str, bool, int):
            return
        if type(item) is float:
            if not math.isfinite(item):
                _fail("NONFINITE_NUMBER", path)
            return
        if decimal_values and type(item) is Decimal:
            if not item.is_finite():
                _fail("NONFINITE_NUMBER", path)
            return
        if type(item) not in (dict, list):
            _fail("NON_JSON_VALUE", path)
        marker = id(item)
        if marker in active:
            _fail("CYCLIC_ALIAS", path)
        active.add(marker)
        if type(item) is dict:
            for key, child in item.items():
                if type(key) is not str:
                    _fail("NON_STRING_KEY", path)
                visit(child, depth + 1, _pointer(path, key))
        else:
            for index, child in enumerate(item):
                visit(child, depth + 1, _pointer(path, index))
        active.remove(marker)

    visit(value, 0, "")


# 重复JSON键直接拒绝，避免后值覆盖改变已声明契约。
def _pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            _fail("DUPLICATE_KEY", detail=key)
        result[key] = value
    return result


class _StrictLoader(yaml.SafeLoader):
    pass


# YAML映射仅字符串键，不接受merge或重复键；不将合并结果当作原契约。
def _yaml_mapping(loader, node):
    result = {}
    yield result
    for key_node, value_node in node.value:
        if key_node.tag == "tag:yaml.org,2002:merge":
            _fail("YAML_MERGE_DENIED")
        key = loader.construct_object(key_node, deep=True)
        if type(key) is not str:
            _fail("NON_STRING_KEY")
        if key in result:
            _fail("DUPLICATE_KEY", detail=key)
        result[key] = loader.construct_object(value_node, deep=False)


_StrictLoader.add_constructor("tag:yaml.org,2002:map", _yaml_mapping)


# 契约浮点须能经当前浮点表示往返保真，精度不支持就显式拒绝。
def _document_float(token):
    value = float(token)
    if not math.isfinite(value):
        _fail("NONFINITE_NUMBER")
    if Decimal(str(value)) != Decimal(token):
        _fail("DOCUMENT_NUMBER_PRECISION_UNSUPPORTED")
    return value


def _yaml_float(loader, node):
    token = node.value.replace("_", "")
    if ":" in token:
        _fail("DOCUMENT_NUMBER_PRECISION_UNSUPPORTED")
    if token.lower() in {".nan", ".inf", "+.inf", "-.inf"}:
        _fail("NONFINITE_NUMBER")
    return _document_float(token)


_StrictLoader.add_constructor("tag:yaml.org,2002:float", _yaml_float)


def _json_load(text, *, decimal_values=False):
    return json.loads(text, object_pairs_hook=_pairs,
                      parse_float=Decimal if decimal_values else _document_float,
                      parse_constant=lambda token: _fail("NONFINITE_NUMBER", detail=token))


# 按实际字节、媒体、UTF-8及图预算读取JSON／安全YAML，仅精确3.0.3可进入编译。
def load_openapi_document(raw: bytes, content_type="application/yaml") -> dict:
    """Decode JSON/YAML without fetching or constructing arbitrary Python types."""
    if type(raw) is not bytes:
        _fail("RAW_BYTES_REQUIRED")
    if len(raw) > MAX_DOCUMENT_BYTES:
        _fail("DOCUMENT_SIZE_LIMIT")
    try:
        text = raw.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        _fail("INVALID_UTF8")
    media = content_type.split(";", 1)[0].strip().lower() if type(content_type) is str else ""
    try:
        if media in {"application/json", "application/vnd.oai.openapi+json"}:
            document = _json_load(text)
        elif media in {"application/yaml", "application/x-yaml", "text/yaml", "application/vnd.oai.openapi"}:
            depth, events = 0, 0
            for event in yaml.parse(text, Loader=_StrictLoader):
                events += 1
                if events > MAX_DOCUMENT_NODES * 3:
                    _fail("DOCUMENT_NODE_LIMIT")
                if isinstance(event, (MappingStartEvent, SequenceStartEvent)):
                    depth += 1
                    if depth > MAX_DEPTH + 1:
                        _fail("DOCUMENT_DEPTH_LIMIT")
                elif isinstance(event, (yaml.events.MappingEndEvent, yaml.events.SequenceEndEvent)):
                    depth -= 1
                if isinstance(event, (ScalarEvent, MappingStartEvent, SequenceStartEvent)) and event.tag is not None and event.tag not in _JSON_TAGS:
                    _fail("YAML_TAG_DENIED", detail=event.tag)
                if isinstance(event, AliasEvent) and events > MAX_DOCUMENT_NODES:
                    _fail("DOCUMENT_NODE_LIMIT")
            document = yaml.load(text, Loader=_StrictLoader)
        else:
            _fail("DOCUMENT_MEDIA_UNSUPPORTED", detail=media)
    except OpenAPIProfileError:
        raise
    except RecursionError:
        _fail("DOCUMENT_DEPTH_LIMIT")
    except (ValueError, yaml.YAMLError, TypeError, OverflowError, DecimalException):
        _fail("DOCUMENT_PARSE_ERROR")
    _bounded_json(document)
    if type(document) is not dict:
        _fail("DOCUMENT_OBJECT_REQUIRED")
    if document.get("openapi") != "3.0.3":
        _fail("OPENAPI_VERSION_UNSUPPORTED", "/openapi", "requires exact 3.0.3")
    return document


def _scalar_equal(left, right):
    if type(left) is bool or type(right) is bool:
        return type(left) is type(right) and left == right
    if _number(left) and _number(right):
        return Decimal(str(left)) == Decimal(str(right))
    return type(left) is type(right) and left == right


# 只编译具名operation的所有响应闭包；即便未命中的状态含不支持语义也拒绝，不裁剪求通过。
def compile_operation(document: dict, method: str, path: str) -> dict:
    """Preflight every response schema of one exact registered operation.

    Only component-schema references are allowed. Unsupported semantics anywhere
    in this closure reject compilation, including an otherwise unused status.
    Request, header, security and other-operation validation are explicit gaps.
    """
    _bounded_json(document)
    if type(document) is not dict or document.get("openapi") != "3.0.3":
        _fail("OPENAPI_VERSION_UNSUPPORTED")
    if type(method) is not str or method.lower() not in {"get", "put", "post", "delete", "options", "head", "patch", "trace"}:
        _fail("METHOD_UNSUPPORTED")
    if type(path) is not str or not path.startswith("/") or "?" in path or "#" in path:
        _fail("OPERATION_PATH_INVALID")
    paths = document.get("paths")
    item = paths.get(path) if type(paths) is dict else None
    operation = item.get(method.lower()) if type(item) is dict else None
    if type(operation) is not dict:
        _fail("OPERATION_NOT_FOUND", path)
    if "$ref" in item or "$ref" in operation:
        _fail("NON_SCHEMA_REFERENCE_DENIED", path)
    responses = operation.get("responses")
    if type(responses) is not dict or not responses:
        _fail("RESPONSES_REQUIRED", path)
    nodes = 0
    schema_gaps = set()

    # 只解components/schemas内引用，拒绝环与兄弟关键字；writeOnly仅在响应方向解除required。
    def schema(source, location, refs=(), depth=0):
        nonlocal nodes
        nodes += 1
        if nodes > MAX_SCHEMA_NODES:
            _fail("SCHEMA_NODE_LIMIT", location)
        if depth > MAX_DEPTH:
            _fail("SCHEMA_DEPTH_LIMIT", location)
        if type(source) is not dict:
            _fail("SCHEMA_OBJECT_REQUIRED", location)
        unknown = set(source) - _KEYWORDS
        if unknown:
            _fail("SCHEMA_KEYWORD_UNSUPPORTED", location, ",".join(sorted(unknown)))
        if "$ref" in source:
            if len(source) != 1:
                _fail("REFERENCE_SIBLINGS_DENIED", location)
            ref = source["$ref"]
            match = _REF.fullmatch(ref) if type(ref) is str else None
            if match is None or "%" in ref:
                _fail("REFERENCE_SCOPE_DENIED", location)
            if ref in refs:
                _fail("REFERENCE_CYCLE", location)
            name = match.group(1).replace("~1", "/").replace("~0", "~")
            components = document.get("components", {})
            schemas = components.get("schemas", {}) if type(components) is dict else {}
            if type(schemas) is not dict or name not in schemas:
                _fail("REFERENCE_DANGLING", location)
            return schema(schemas[name], ref, refs + (ref,), depth + 1)
        result = copy.deepcopy(source)
        typename = source.get("type")
        if "type" in source and (type(typename) is not str or typename not in _TYPES):
            _fail("SCHEMA_TYPE_UNSUPPORTED", location)
        for key in _BOOLS | _EXCLUSIVE:
            if key in source and type(source[key]) is not bool:
                _fail("SCHEMA_KEYWORD_VALUE", _pointer(location, key))
        if source.get("readOnly") is True and source.get("writeOnly") is True:
            _fail("READ_WRITE_ONLY_CONFLICT", location)
        for key in ("title", "description"):
            if key in source and type(source[key]) is not str:
                _fail("SCHEMA_ANNOTATION_VALUE", _pointer(location, key))
        if "deprecated" in source and type(source["deprecated"]) is not bool:
            _fail("SCHEMA_ANNOTATION_VALUE", _pointer(location, "deprecated"))
        if "nullable" in source and typename is None:
            _fail("NULLABLE_REQUIRES_TYPE", location)
        groups = (({"properties", "required", "additionalProperties", "minProperties", "maxProperties"}, {"object"}),
                  ({"items", "minItems", "maxItems"}, {"array"}),
                  ({"minLength", "maxLength"}, {"string"}),
                  (_NUMBERS | _EXCLUSIVE, {"integer", "number"}))
        for keys, types in groups:
            if set(source) & keys and typename not in types:
                _fail("SCHEMA_TYPE_REQUIRED_FOR_KEYWORD", location)
        if "enum" in source:
            values = source["enum"]
            if type(values) is not list or not values or any(type(value) in (list, dict) for value in values):
                _fail("SCALAR_ENUM_REQUIRED", location)
            seen = set()
            for value in values:
                token = ("number", Decimal(str(value))) if _number(value) else (type(value).__name__, value)
                if token in seen:
                    _fail("ENUM_DUPLICATE_VALUE", location)
                seen.add(token)
        for key in _NUMBERS:
            if key in source and not _number(source[key]):
                _fail("SCHEMA_KEYWORD_VALUE", _pointer(location, key))
        for key, bound in (("exclusiveMinimum", "minimum"), ("exclusiveMaximum", "maximum")):
            if source.get(key) is True and bound not in source:
                _fail("EXCLUSIVE_BOUND_MISSING", _pointer(location, key))
        for key in _COUNTS:
            if key in source and (type(source[key]) is not int or source[key] < 0):
                _fail("SCHEMA_KEYWORD_VALUE", _pointer(location, key))
        if typename == "object":
            properties = source.get("properties", {})
            if type(properties) is not dict:
                _fail("PROPERTIES_OBJECT_REQUIRED", location)
            result["properties"] = {key: schema(value, _pointer(_pointer(location, "properties"), key), refs, depth + 1) for key, value in properties.items()}
            required = source.get("required", [])
            if type(required) is not list or any(type(value) is not str for value in required) or len(set(required)) != len(required):
                _fail("REQUIRED_STRING_LIST", location)
            result["required"] = [key for key in required if not result["properties"].get(key, {}).get("writeOnly", False)]
            additional = source.get("additionalProperties", True)
            if type(additional) is not bool and additional != {}:
                _fail("ADDITIONAL_PROPERTIES_SCHEMA_UNSUPPORTED", location)
            if type(additional) is not bool and type(additional) is not dict:
                _fail("SCHEMA_KEYWORD_VALUE", location)
            result["additionalProperties"] = (schema(additional, _pointer(location, "additionalProperties"), refs, depth + 1)
                                              if type(additional) is dict else additional)
            if not properties:
                schema_gaps.add("至少一个响应对象只约束对象形状，未声明字段 properties")
        if typename == "array":
            if "items" not in source:
                _fail("ARRAY_ITEMS_REQUIRED", location)
            result["items"] = schema(source["items"], _pointer(location, "items"), refs, depth + 1)
        if not source or not set(source) - ANNOTATIONS - {"readOnly", "writeOnly"}:
            schema_gaps.add("至少一个响应 schema 未声明类型或字段约束")
        return result

    compiled = []
    gaps = {
        "仅验证所选 operation 的响应状态及声明的 JSON 响应约束；不做业务正确性或质量/安全判定",
        "请求参数、请求正文、鉴权/security、响应 headers/links 及其他 operation 未验证",
        "writeOnly 仅按响应方向解除 required；不把 SHOULD NOT 返回提升为额外硬性规则",
    }
    for selector, response in responses.items():
        if type(selector) is not str or _STATUS.fullmatch(selector) is None:
            _fail("RESPONSE_STATUS_SELECTOR_UNSUPPORTED", path)
        if type(response) is not dict:
            _fail("RESPONSE_OBJECT_REQUIRED", path)
        if "$ref" in response:
            _fail("NON_SCHEMA_REFERENCE_DENIED", path)
        if type(response.get("description")) is not str:
            _fail("RESPONSE_DESCRIPTION_REQUIRED", path)
        unknown = set(response) - {"description", "content", "headers", "links"}
        if unknown:
            _fail("RESPONSE_KEYWORD_UNSUPPORTED", path, ",".join(sorted(unknown)))
        content = response.get("content", {})
        if type(content) is not dict:
            _fail("RESPONSE_CONTENT_OBJECT_REQUIRED", path)
        media_map = {}
        for media, media_object in content.items():
            normalized = media.lower() if type(media) is str else ""
            if _JSON_MEDIA.fullmatch(normalized) is None:
                _fail("RESPONSE_MEDIA_UNSUPPORTED", path, normalized)
            if normalized in media_map:
                _fail("RESPONSE_MEDIA_DUPLICATE", path)
            if type(media_object) is not dict or set(media_object) - {"schema", "example", "examples"}:
                _fail("MEDIA_OBJECT_UNSUPPORTED", path)
            media_map[normalized] = schema(media_object.get("schema", {}), _pointer(_pointer(path, selector), media))
        if not media_map:
            gaps.add("至少一个响应未声明 content；该状态只比较状态码，正文未覆盖")
        compiled.append({"selector": selector, "content": media_map})
    return {"profile": PROFILE, "method": method.upper(), "path": path,
            "responses": compiled, "request_validation": "not_covered",
            "schema_nodes": nodes, "coverage_gaps": sorted(gaps | schema_gaps)}


def _type_name(value):
    if value is None:
        return "null"
    return {dict: "object", list: "array", str: "string", bool: "boolean", int: "integer", float: "number"}.get(type(value), "unsupported")


# 按精确状态、状态族、default的顺序选择响应，再比较声明JSON约束；无content只覆盖状态码。
def compare_response(compiled: dict, status_code: int, body_bytes: bytes,
                     content_type="application/json") -> dict:
    """Compare one actual response; malformed expected JSON is a mismatch.

    Profile/loading errors are exceptions; an observed invalid JSON response is
    a contract observation inconsistency, not an executor failure.
    """
    _bounded_json(compiled, max_depth=MAX_DEPTH + 8)
    if type(compiled) is not dict or compiled.get("profile") != PROFILE:
        _fail("COMPILED_PROFILE_INVALID")
    if type(status_code) is not int or not 100 <= status_code <= 599 or type(body_bytes) is not bytes:
        _fail("RESPONSE_ARGUMENT_INVALID")
    responses = compiled.get("responses")
    if type(responses) is not list:
        _fail("COMPILED_PROFILE_INVALID")
    by_selector = {item["selector"]: item for item in responses}
    selector = next((key for key in (str(status_code), str(status_code)[0] + "XX", "default") if key in by_selector), None)
    issues, truncated = [], False

    # 诊断达到上限后保留截断标记，不无限累积错误细节。
    def issue(code, path="", expected=None, actual=None):
        nonlocal truncated
        if len(issues) >= MAX_ISSUES:
            truncated = True
            return
        issues.append({"code": code, "path": path, "expected": expected, "actual": actual})

    result = {"profile": PROFILE, "observation": "观察一致", "matched": True,
              "status_code": status_code, "status_selector": selector,
              "body_checked": False, "issues": issues,
              "coverage_gaps": copy.deepcopy(compiled.get("coverage_gaps", []))}

    def finish():
        result["matched"] = not issues
        result["observation"] = "观察一致" if not issues else "观察不一致"
        result["issues_truncated"] = truncated
        return result

    if selector is None:
        issue("STATUS_NOT_DECLARED", expected=list(by_selector), actual=status_code)
        return finish()
    content = by_selector[selector]["content"]
    if not content:
        return finish()
    media = content_type.split(";", 1)[0].strip().lower() if type(content_type) is str else ""
    if media not in content:
        issue("CONTENT_TYPE_MISMATCH", expected=list(content), actual=media)
        return finish()
    if len(body_bytes) > MAX_BYTES:
        issue("RESPONSE_SIZE_LIMIT", expected=MAX_BYTES, actual=len(body_bytes))
        return finish()
    try:
        value = _json_load(body_bytes.decode("utf-8", errors="strict"), decimal_values=True)
        _bounded_json(value, decimal_values=True)
    except (OpenAPIProfileError, ValueError, RecursionError, OverflowError, DecimalException) as exc:
        issue("RESPONSE_JSON_INVALID", actual=getattr(exc, "code", type(exc).__name__))
        return finish()
    result["body_checked"] = True

    # 精确区分布尔与数值类型，按已编译约束递归比较，不从响应推断新schema。
    def compare(rule, actual, path):
        typename = rule.get("type")
        if actual is None:
            if typename is not None and rule.get("nullable") is not True:
                issue("TYPE_MISMATCH", path, typename, "null")
            if "enum" in rule and not any(_scalar_equal(actual, entry) for entry in rule["enum"]):
                issue("ENUM_MISMATCH", path, "declared enum", "null")
            return
        checks = {"object": type(actual) is dict, "array": type(actual) is list,
                  "string": type(actual) is str,
                  "integer": _number(actual) and Decimal(str(actual)) == Decimal(str(actual)).to_integral_value(),
                  "number": _number(actual), "boolean": type(actual) is bool}
        if typename is not None and not checks[typename]:
            issue("TYPE_MISMATCH", path, typename, _type_name(actual))
            return
        if "enum" in rule and not any(_scalar_equal(actual, entry) for entry in rule["enum"]):
            issue("ENUM_MISMATCH", path, "declared enum", _type_name(actual))
        if type(actual) is dict:
            properties = rule.get("properties", {})
            for key in rule.get("required", []):
                if key not in actual:
                    issue("REQUIRED_PROPERTY_MISSING", _pointer(path, key))
            for key, child in actual.items():
                if key in properties:
                    compare(properties[key], child, _pointer(path, key))
                elif rule.get("additionalProperties", True) is False:
                    issue("ADDITIONAL_PROPERTY_DENIED", _pointer(path, key))
        elif type(actual) is list and "items" in rule:
            for index, child in enumerate(actual):
                compare(rule["items"], child, _pointer(path, index))
        if _number(actual):
            numeric = Decimal(str(actual))
            if "minimum" in rule and (numeric < Decimal(str(rule["minimum"])) or rule.get("exclusiveMinimum") is True and numeric == Decimal(str(rule["minimum"]))):
                issue("MINIMUM_MISMATCH", path, rule["minimum"])
            if "maximum" in rule and (numeric > Decimal(str(rule["maximum"])) or rule.get("exclusiveMaximum") is True and numeric == Decimal(str(rule["maximum"]))):
                issue("MAXIMUM_MISMATCH", path, rule["maximum"])
        for kind, minimum, maximum in ((str, "minLength", "maxLength"), (list, "minItems", "maxItems"), (dict, "minProperties", "maxProperties")):
            if type(actual) is kind:
                if minimum in rule and len(actual) < rule[minimum]:
                    issue("MINIMUM_SIZE_MISMATCH", path, rule[minimum], len(actual))
                if maximum in rule and len(actual) > rule[maximum]:
                    issue("MAXIMUM_SIZE_MISMATCH", path, rule[maximum], len(actual))

    compare(content[media], value, "")
    return finish()
