# 声明式业务流程编译／响应对照，不做I/O；解析出请求不等于获准发送，执行及预算仍属可信驱动。
"""Closed, declarative D4 HTTP flow configuration; this module performs no I/O.

References are structured JSON, never scripts or free-form templates. The caller
owns target authorization, request charging, execution, evidence and cleanup.
Producing a request here does not authorize sending it. ``source`` identifies a
frozen oracle, rather than supplying an independently verified business rule.
"""
from __future__ import annotations

from copy import deepcopy
from decimal import Decimal, InvalidOperation
import hashlib
import json
import math
import re
from urllib.parse import quote, unquote, urlsplit
from uuid import UUID


OBSERVATIONS = ("观察一致", "观察不一致", "错误", "未执行")
MAX_STEPS = 16
MAX_JSON_BYTES = 65536
MAX_PATH = 2048
_ID = re.compile(r"[A-Za-z][A-Za-z0-9_-]{0,63}\Z")
_REF = re.compile(r"[A-Za-z][A-Za-z0-9_.:-]{0,127}\Z")
_HASH = re.compile(r"[0-9a-f]{64}\Z")
_TYPES = {"string", "integer", "number", "boolean", "null"}
_LIMIT = 2 ** 53 - 1


class FlowValidationError(ValueError):
    """A configuration is outside the frozen D4 flow profile."""


class FlowResolutionError(ValueError):
    """A runtime response does not provide the declared bounded scalar."""


class FlowDependencyError(FlowResolutionError):
    """A prerequisite was not consistent; no dependent request was produced."""


def _reject(code):
    raise FlowValidationError(code)


# 字段集合封闭，缺必填或多出字段均拒绝，不将未知表达式当兼容语法。
def _fields(value, required, optional=()):
    if type(value) is not dict or not set(required) <= set(value) or set(value) - set(required) - set(optional):
        _reject("FLOW_FIELDS_INVALID")


def _text(value, maximum=1024, *, empty=False):
    if type(value) is not str or len(value) > maximum or (not value and not empty):
        _reject("FLOW_TEXT_INVALID")
    if any(ord(char) < 32 or ord(char) == 127 for char in value):
        _reject("FLOW_CONTROL_CHARACTER_DENIED")
    return value


def _identifier(value):
    if type(value) is not str or not _ID.fullmatch(value):
        _reject("FLOW_IDENTIFIER_INVALID")


# 先限深度、节点、数值及字节，再作规范摘要，配置只能包含有界JSON数据。
def _json(value):
    """Bound structures before recursive validation or canonical hashing."""
    nodes = 0

    def visit(item, depth):
        nonlocal nodes
        nodes += 1
        if depth > 12 or nodes > 4096:
            _reject("FLOW_JSON_LIMIT")
        if item is None or type(item) is bool:
            return
        if type(item) is int:
            if abs(item) > _LIMIT:
                _reject("FLOW_NUMBER_LIMIT")
            return
        if type(item) is float:
            if not math.isfinite(item) or abs(item) > _LIMIT:
                _reject("FLOW_NUMBER_LIMIT")
            return
        if type(item) is str:
            if len(item) > 8192:
                _reject("FLOW_STRING_LIMIT")
            return
        if type(item) is list:
            for child in item:
                visit(child, depth + 1)
            return
        if type(item) is dict:
            for key, child in item.items():
                if type(key) is not str or len(key) > 1024:
                    _reject("FLOW_JSON_KEY_INVALID")
                visit(child, depth + 1)
            return
        _reject("FLOW_JSON_TYPE_INVALID")

    visit(value, 0)
    try:
        raw = json.dumps(value, ensure_ascii=False, allow_nan=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    except (UnicodeError, ValueError, TypeError) as error:
        raise FlowValidationError("FLOW_JSON_INVALID") from error
    if len(raw) > MAX_JSON_BYTES:
        _reject("FLOW_JSON_LIMIT")
    return raw


def _data_digest(data):
    if type(data) is not dict:
        _reject("FLOW_DATA_INVALID")
    for key in data:
        _identifier(key)
    return hashlib.sha256(_json(data)).hexdigest()


# 原始数字先保留Decimal，只有往返精度不损失才转换；重复键、深层及精度缺口显式报错。
def parse_response_json(raw: bytes):
    """Decode captured UTF-8 HTTP bytes without silent decimal rounding.

    Numbers are first read as Decimal. Integral values inside the frozen numeric
    range become integers. Other values become floats only if their serialized
    JSON decimal round-trip retains the exact original numeric value. Different
    spellings of the same number (1, 1.0, 1e0) may normalize; differing values may
    never normalize into equality. Unsupported precision is an explicit error.
    Duplicate keys, non-finite values and the same size/depth/node/string limits
    as flow data are rejected. No default json.loads path is safe as a substitute.
    """
    if type(raw) is not bytes:
        raise FlowResolutionError("FLOW_RESPONSE_JSON_BYTES_REQUIRED")
    if len(raw) > MAX_JSON_BYTES:
        raise FlowResolutionError("FLOW_RESPONSE_JSON_LIMIT")
    try:
        text = raw.decode("utf-8", errors="strict")
    except UnicodeError as error:
        raise FlowResolutionError("FLOW_RESPONSE_JSON_UTF8_INVALID") from error
    depth, quoted, escaped = 0, False, False
    for character in text:
        if quoted:
            if escaped:
                escaped = False
            elif character == "\\":
                escaped = True
            elif character == '"':
                quoted = False
        elif character == '"':
            quoted = True
        elif character in "[{":
            depth += 1
            if depth > 13:
                raise FlowResolutionError("FLOW_RESPONSE_JSON_DEPTH_LIMIT")
        elif character in "]}":
            depth -= 1

    def pairs(entries):
        result = {}
        for key, value in entries:
            if key in result:
                raise FlowResolutionError("FLOW_RESPONSE_JSON_DUPLICATE_KEY")
            result[key] = value
        return result

    def nonfinite(_value):
        raise FlowResolutionError("FLOW_RESPONSE_JSON_NONFINITE_DENIED")

    try:
        document = json.loads(text, parse_int=Decimal, parse_float=Decimal,
                              parse_constant=nonfinite, object_pairs_hook=pairs)
    except (ValueError, InvalidOperation, RecursionError) as error:
        if isinstance(error, FlowResolutionError):
            raise
        raise FlowResolutionError("FLOW_RESPONSE_JSON_INVALID") from error

    def convert(value):
        if type(value) is Decimal:
            if not value.is_finite() or value.copy_abs() > _LIMIT:
                raise FlowResolutionError("FLOW_RESPONSE_JSON_NUMBER_LIMIT")
            if value == value.to_integral_value():
                return int(value)
            floating = float(value)
            if not math.isfinite(floating) or Decimal(json.dumps(floating, allow_nan=False)) != value:
                raise FlowResolutionError("FLOW_RESPONSE_JSON_PRECISION_UNSUPPORTED")
            return floating
        if type(value) is dict:
            return {key: convert(child) for key, child in value.items()}
        if type(value) is list:
            return [convert(child) for child in value]
        return value

    document = convert(document)
    try:
        _json(document)
    except FlowValidationError as error:
        raise FlowResolutionError("FLOW_RESPONSE_JSON_INVALID:" + str(error)) from error
    return document


def _pointer(pointer):
    _text(pointer, 1024, empty=True)
    if pointer and not pointer.startswith("/"):
        _reject("FLOW_JSON_POINTER_INVALID")
    tokens = [] if not pointer else pointer[1:].split("/")
    if len(tokens) > 16 or any(re.search(r"~(?![01])", token) for token in tokens):
        _reject("FLOW_JSON_POINTER_INVALID")
    return [token.replace("~1", "/").replace("~0", "~") for token in tokens]


def _lookup(document, pointer):
    current = document
    for token in _pointer(pointer):
        if type(current) is dict and token in current:
            current = current[token]
        elif type(current) is list and re.fullmatch(r"0|[1-9][0-9]*", token) and int(token) < len(current):
            current = current[int(token)]
        else:
            return False, None
    return True, current


def _source(source):
    _fields(source, {"ref", "sha256", "locator"})
    _text(source["ref"], 2048)
    _text(source["locator"], 512)
    if type(source["sha256"]) is not str or not _HASH.fullmatch(source["sha256"]):
        _reject("FLOW_SOURCE_DIGEST_INVALID")


def _scalar(value):
    return value is None or type(value) in {str, int, float, bool}


def _typed(value, expression, error_class=FlowValidationError):
    kind = expression["type"]
    valid = {
        "string": type(value) is str,
        "integer": type(value) is int,
        "number": type(value) in {int, float},
        "boolean": type(value) is bool,
        "null": value is None,
    }[kind]
    if not valid:
        raise error_class("FLOW_REFERENCE_TYPE_INVALID")
    if kind in {"integer", "number"}:
        if abs(value) > _LIMIT or not math.isfinite(value) or not expression["minimum"] <= value <= expression["maximum"]:
            raise error_class("FLOW_REFERENCE_BOUND_EXCEEDED")
    if kind == "string" and not expression.get("min_length", 0) <= len(value) <= expression["max_length"]:
        raise error_class("FLOW_REFERENCE_BOUND_EXCEEDED")
    return value


# 表达式只引用冻结data、规范Run ID或前序响应；引用必须声明类型和边界，并登记依赖。
def _expression(value, available, data, dependencies):
    """Validate an expression, returning whether it is an expression."""
    if type(value) is not dict:
        return False
    if "concat" in value:
        _fields(value, {"concat", "max_length"})
        if type(value["max_length"]) is not int or not 1 <= value["max_length"] <= 1024:
            _reject("FLOW_CONCAT_LIMIT_INVALID")
        if type(value["concat"]) is not list or not 1 <= len(value["concat"]) <= 8:
            _reject("FLOW_CONCAT_PARTS_INVALID")
        for part in value["concat"]:
            if type(part) is str:
                _text(part, 1024, empty=True)
            elif not (_expression(part, available, data, dependencies) and type(part) is dict
                      and part.get("ref") in {"data", "run_id"}
                      and (part["ref"] == "run_id" or part.get("type") == "string")):
                _reject("FLOW_CONCAT_PART_INVALID")
        return True
    if "ref" not in value:
        return False
    kind = value["ref"]
    if type(kind) is not str:
        _reject("FLOW_REFERENCE_KIND_INVALID")
    if kind == "run_id":
        _fields(value, {"ref"})
        return True
    if kind not in {"data", "response"}:
        _reject("FLOW_REFERENCE_KIND_INVALID")
    required = {"ref", "type"} | ({"key"} if kind == "data" else {"step_id", "pointer"})
    bounds = {"minimum", "maximum", "min_length", "max_length"}
    _fields(value, required, bounds)
    if type(value["type"]) is not str or value["type"] not in _TYPES:
        _reject("FLOW_REFERENCE_TYPE_INVALID")
    scalar_type = value["type"]
    present = set(value) & bounds
    if scalar_type in {"integer", "number"}:
        if present != {"minimum", "maximum"}:
            _reject("FLOW_REFERENCE_BOUNDS_REQUIRED")
        for name in ("minimum", "maximum"):
            bound = value[name]
            if type(bound) not in {int, float} or not math.isfinite(bound) or abs(bound) > _LIMIT:
                _reject("FLOW_REFERENCE_BOUND_INVALID")
            if scalar_type == "integer" and type(bound) is not int:
                _reject("FLOW_REFERENCE_BOUND_INVALID")
        if value["minimum"] > value["maximum"]:
            _reject("FLOW_REFERENCE_BOUND_INVALID")
    elif scalar_type == "string":
        if "max_length" not in present or present - {"min_length", "max_length"}:
            _reject("FLOW_REFERENCE_BOUNDS_REQUIRED")
        if type(value["max_length"]) is not int or not 0 <= value["max_length"] <= 1024:
            _reject("FLOW_REFERENCE_BOUND_INVALID")
        if type(value.get("min_length", 0)) is not int or not 0 <= value.get("min_length", 0) <= value["max_length"]:
            _reject("FLOW_REFERENCE_BOUND_INVALID")
    elif present:
        _reject("FLOW_REFERENCE_BOUND_INVALID")
    if kind == "data":
        _identifier(value["key"])
        if value["key"] not in data:
            _reject("FLOW_DATA_REFERENCE_MISSING")
        _typed(data[value["key"]], value)
    else:
        _identifier(value["step_id"])
        _pointer(value["pointer"])
        if value["step_id"] not in available:
            _reject("FLOW_PRIOR_REFERENCE_REQUIRED")
        dependencies.add(value["step_id"])
    return True


def _value(value, available, data, dependencies, *, scalar=False):
    if _expression(value, available, data, dependencies):
        return
    if scalar:
        if not _scalar(value):
            _reject("FLOW_SCALAR_REQUIRED")
    elif type(value) is dict:
        for child in value.values():
            _value(child, available, data, dependencies)
    elif type(value) is list:
        for child in value:
            _value(child, available, data, dependencies)


# 解码前后都守住相对HTTP路径边界，拒绝二次编码、分隔符和父级跳转。
def _path(path):
    _text(path, MAX_PATH)
    if not path.startswith("/") or "//" in path or "\\" in path or "?" in path or "#" in path:
        _reject("FLOW_RELATIVE_PATH_REQUIRED")
    if re.search(r"%(?![0-9a-fA-F]{2})", path):
        _reject("FLOW_PATH_ENCODING_INVALID")
    try:
        decoded = unquote(path, encoding="utf-8", errors="strict")
        parsed = urlsplit(path)
    except (UnicodeError, ValueError) as error:
        raise FlowValidationError("FLOW_PATH_ENCODING_INVALID") from error
    if (parsed.scheme or parsed.netloc or parsed.query or parsed.fragment
            or any(ord(char) < 32 or ord(char) == 127 for char in decoded)
            or "\\" in decoded or "%" in decoded or "//" in decoded
            or "?" in decoded or "#" in decoded
            or any(token in {".", ".."} for token in decoded.split("/"))
            or re.search(r"%(?:2f|5c)", path, re.IGNORECASE)):
        _reject("FLOW_PATH_BOUNDARY_DENIED")
    return path


def _path_config(path, available, data, dependencies):
    if type(path) is str:
        _path(path)
        return
    _fields(path, {"segments"})
    if type(path["segments"]) is not list or not 1 <= len(path["segments"]) <= 16:
        _reject("FLOW_PATH_SEGMENTS_INVALID")
    sample = []
    for part in path["segments"]:
        if type(part) is str:
            _text(part, MAX_PATH, empty=True)
            sample.append(part)
        elif _expression(part, available, data, dependencies):
            if part.get("ref") != "run_id" and part.get("type") not in {"string", "integer"}:
                _reject("FLOW_PATH_SCALAR_INVALID")
            sample.append("reference")
        else:
            _reject("FLOW_PATH_SEGMENTS_INVALID")
    _path("".join(sample))


def _expectation(expectation, available, data, dependencies):
    _fields(expectation, {"status"}, {"json"})
    if type(expectation["status"]) is not int or not 100 <= expectation["status"] <= 599:
        _reject("FLOW_EXPECTED_STATUS_INVALID")
    checks = expectation.get("json", [])
    if type(checks) is not list or len(checks) > 32:
        _reject("FLOW_EXPECTATION_LIMIT")
    seen = set()
    for check in checks:
        _fields(check, {"pointer"}, {"exists", "equals"})
        _pointer(check["pointer"])
        if check["pointer"] in seen:
            _reject("FLOW_EXPECTATION_DUPLICATE")
        seen.add(check["pointer"])
        if not ({"exists", "equals"} & set(check)):
            _reject("FLOW_EXPECTATION_EMPTY")
        if "exists" in check and type(check["exists"]) is not bool:
            _reject("FLOW_EXPECTATION_EXISTS_INVALID")
        if "equals" in check:
            if check.get("exists", True) is not True:
                _reject("FLOW_EXPECTATION_CONFLICT")
            _value(check["equals"], available, data, dependencies, scalar=True)


# 按顺序核步骤、身份引用及oracle来源；DELETE只能结构绑定同身份前序创建，但资源实属本Run仍由驱动核验。
def validate_flow(flow, identities, data):
    """Validate the closed v1 flow and return a JSON-only compilation.

    identities maps a logical reference to {scheme, credential_ref, roles?}; no
    credential value is accepted or included in the result. Data is separately
    frozen by canonical digest and contains JSON, never executable expressions.
    """
    _json(flow)
    digest = _data_digest(data)
    _fields(flow, {"version", "flow_id", "steps"})
    if type(flow["version"]) is not int or flow["version"] != 1:
        _reject("FLOW_VERSION_UNSUPPORTED")
    _identifier(flow["flow_id"])
    if type(identities) is not dict or not 1 <= len(identities) <= 32:
        _reject("FLOW_IDENTITIES_INVALID")
    for name, identity in identities.items():
        _identifier(name)
        _fields(identity, {"scheme", "credential_ref"}, {"roles"})
        if type(identity["scheme"]) is not str or identity["scheme"] not in {"basic", "token"}:
            _reject("FLOW_IDENTITY_SCHEME_INVALID")
        if type(identity["credential_ref"]) is not str or not _REF.fullmatch(identity["credential_ref"]):
            _reject("FLOW_CREDENTIAL_REFERENCE_REQUIRED")
        if "roles" in identity:
            roles = identity["roles"]
            if type(roles) is not list or len(roles) > 16 or len(set(map(str, roles))) != len(roles):
                _reject("FLOW_IDENTITY_ROLES_INVALID")
            for role in roles:
                _text(role, 128)
    steps = flow["steps"]
    if type(steps) is not list or not 1 <= len(steps) <= MAX_STEPS:
        _reject("FLOW_STEPS_LIMIT")
    available, dependencies, used_identities, previous_steps = set(), {}, set(), {}
    for step in steps:
        _fields(step, {"step_id", "method", "path", "identity_ref", "expect", "source"}, {"query", "body"})
        _identifier(step["step_id"])
        if step["step_id"] in available:
            _reject("FLOW_STEP_DUPLICATE")
        if type(step["method"]) is not str or step["method"] not in {"GET", "POST", "PATCH", "PUT", "DELETE"}:
            _reject("FLOW_METHOD_UNSUPPORTED")
        _identifier(step["identity_ref"])
        if step["identity_ref"] not in identities:
            _reject("FLOW_IDENTITY_REFERENCE_MISSING")
        used_identities.add(step["identity_ref"])
        needed = set()
        _source(step["source"])
        _path_config(step["path"], available, data, needed)
        if step["method"] == "DELETE":
            # This is only a structural binding. The trusted driver still has
            # to prove this Run created the resource before authorizing DELETE.
            path = step["path"]
            references = [] if type(path) is not dict else [part for part in path["segments"] if type(part) is dict]
            if len(references) != 1:
                _reject("FLOW_DELETE_CREATE_BINDING_REQUIRED")
            reference = references[0]
            creator = previous_steps.get(reference.get("step_id"))
            if (reference.get("ref") != "response" or reference.get("pointer") != "/id"
                    or reference.get("type") != "integer" or reference.get("minimum", 0) < 1
                    or creator is None or creator["method"] != "POST" or creator["expect"]["status"] != 201
                    or creator["identity_ref"] != step["identity_ref"]):
                _reject("FLOW_DELETE_CREATE_BINDING_REQUIRED")
        query = step.get("query", {})
        if type(query) is not dict or len(query) > 32:
            _reject("FLOW_QUERY_INVALID")
        for key, value in query.items():
            _text(key, 128)
            _value(value, available, data, needed, scalar=True)
        if "body" in step:
            if step["method"] == "GET":
                _reject("FLOW_GET_BODY_DENIED")
            _value(step["body"], available, data, needed)
        _expectation(step["expect"], available, data, needed)
        dependencies[step["step_id"]] = sorted(needed)
        available.add(step["step_id"])
        previous_steps[step["step_id"]] = step
    return {"schema": "d4-flow-v1", "flow_id": flow["flow_id"], "steps": deepcopy(steps),
            "identity_refs": sorted(used_identities), "dependencies": dependencies, "data_sha256": digest}


# 前序观察须一致才能取有界标量；缺字段或前置失败不补值。
def _resolve(value, responses, data, run_id):
    if type(value) is dict and "concat" in value:
        result = "".join(_resolve(part, responses, data, run_id) for part in value["concat"])
        if len(result) > value["max_length"]:
            raise FlowResolutionError("FLOW_CONCAT_BOUND_EXCEEDED")
        return result
    if type(value) is dict and "ref" in value:
        if value["ref"] == "run_id":
            return run_id
        if value["ref"] == "data":
            return _typed(data[value["key"]], value, FlowResolutionError)
        response = responses.get(value["step_id"])
        if type(response) is not dict or response.get("observation") != "观察一致":
            raise FlowDependencyError("FLOW_DEPENDENCY_NOT_CONSISTENT:" + value["step_id"])
        found, result = _lookup(response.get("json_body"), value["pointer"])
        if not found:
            raise FlowResolutionError("FLOW_RESPONSE_POINTER_MISSING")
        return _typed(result, value, FlowResolutionError)
    if type(value) is dict:
        return {key: _resolve(child, responses, data, run_id) for key, child in value.items()}
    if type(value) is list:
        return [_resolve(child, responses, data, run_id) for child in value]
    return value


# 生成当前步骤前重新核冻结data及所有前序实际事实，不只核被直接引用的步骤。
def resolve_step(compiled, step_id, prior_responses, data, *, run_id):
    """Resolve a request without sending it; failed references block the step.

    ``prior_responses`` maps step IDs to {observation, status_code, json_body};
    json_body must originate from parse_response_json on the captured raw bytes.
    Every earlier sequential step needs consistent, comparable facts even if no
    field reference points to it. Missing/failed preconditions produce no request.
    run_id must be the canonical UUID supplied by the trusted Run owner. It is
    never an arbitrary user template parameter. Query values remain scalars for
    the trusted driver to encode with urlencode; this module never joins URLs.
    """
    _fields(compiled, {"schema", "flow_id", "steps", "identity_refs", "dependencies", "data_sha256"})
    if compiled["schema"] != "d4-flow-v1" or compiled["data_sha256"] != _data_digest(data):
        raise FlowResolutionError("FLOW_FROZEN_DATA_CHANGED")
    try:
        if type(run_id) is not str or str(UUID(run_id)) != run_id:
            raise ValueError("noncanonical UUID")
    except (ValueError, AttributeError) as error:
        raise FlowResolutionError("FLOW_RUN_ID_INVALID") from error
    if type(prior_responses) is not dict:
        raise FlowResolutionError("FLOW_PRIOR_RESPONSES_INVALID")
    selected = [step for step in compiled["steps"] if step["step_id"] == step_id]
    if len(selected) != 1:
        raise FlowResolutionError("FLOW_STEP_UNKNOWN")
    for predecessor in compiled["steps"]:
        previous_id = predecessor["step_id"]
        if previous_id == step_id:
            break
        fact = prior_responses.get(previous_id)
        if type(fact) is not dict or fact.get("observation") != "观察一致":
            raise FlowDependencyError("FLOW_PREDECESSOR_NOT_CONSISTENT:" + previous_id)
        expectation = _resolve(predecessor["expect"], prior_responses, data, run_id)
        comparison = compare_expectation(expectation, fact.get("status_code"), fact.get("json_body"), data)
        if comparison["observation"] != "观察一致":
            raise FlowDependencyError("FLOW_PREDECESSOR_FACTS_NOT_CONSISTENT:" + previous_id)
    for dependency in compiled["dependencies"][step_id]:
        if type(prior_responses.get(dependency)) is not dict or prior_responses[dependency].get("observation") != "观察一致":
            raise FlowDependencyError("FLOW_DEPENDENCY_NOT_CONSISTENT:" + dependency)
    step = selected[0]
    path = step["path"]
    if type(path) is dict:
        path = "".join(part if type(part) is str else quote(str(_resolve(part, prior_responses, data, run_id)), safe="")
                       for part in path["segments"])
    _path(path)
    result = {"step_id": step_id, "method": step["method"], "path": path,
              "query": _resolve(step.get("query", {}), prior_responses, data, run_id),
              "body": _resolve(step.get("body"), prior_responses, data, run_id),
              "identity_ref": step["identity_ref"],
              "expect": _resolve(step["expect"], prior_responses, data, run_id),
              "source": deepcopy(step["source"]), "dependencies": list(compiled["dependencies"][step_id])}
    _json(result)
    return result


def _equal(expected, actual):
    if type(expected) in {int, float} and type(actual) in {int, float}:
        return math.isfinite(actual) and expected == actual
    return type(expected) is type(actual) and expected == actual


# 只比较固定状态码及显式字段存在性／等值关系；缺有效事实记错误，不推断业务正确或安全。
def compare_expectation(expectation, status_code, json_body, data):
    """Compare recorded HTTP facts; no business quality/security verdict.

    The trusted driver MUST parse captured response bytes with parse_response_json
    before calling this function or retaining prior_responses. An already rounded
    float cannot reveal or recover the lost original precision. Resolved
    expectations are recommended. Data-only expressions are supported
    for direct comparison; response/run_id references require resolve_step.
    Missing response/status or invalid JSON facts produce ``错误``. A differing
    status, missing field, wrong type or value produces ``观察不一致``.
    """
    issues, checks = [], []
    try:
        _data_digest(data)
        _json(expectation)
        _expectation(expectation, set(), data, set())
        def require_data_only(item):
            if type(item) is dict:
                if "ref" in item and item["ref"] != "data":
                    raise FlowResolutionError("FLOW_EXPECTATION_REQUIRES_RESOLUTION")
                for child in item.values():
                    require_data_only(child)
            elif type(item) is list:
                for child in item:
                    require_data_only(child)
        require_data_only(expectation)
        expected = _resolve(expectation, {}, data, None)
        if type(status_code) is not int or not 100 <= status_code <= 599:
            raise FlowResolutionError("FLOW_HTTP_STATUS_UNAVAILABLE")
        _json(json_body)
    except (FlowValidationError, FlowResolutionError, KeyError) as error:
        return {"observation": "错误", "issues": [str(error)], "checks": []}
    equal = expected["status"] == status_code
    checks.append({"kind": "status", "expected": expected["status"], "actual": status_code, "equal": equal})
    if not equal:
        issues.append("状态码与预期不同")
    for check in expected.get("json", []):
        found, actual = _lookup(json_body, check["pointer"])
        if "exists" in check:
            equal = found is check["exists"]
            checks.append({"kind": "exists", "pointer": check["pointer"], "expected": check["exists"], "actual": found, "equal": equal})
            if not equal:
                issues.append("字段存在性与预期不同:" + check["pointer"])
        if "equals" in check:
            equal = found and _equal(check["equals"], actual)
            checks.append({"kind": "equals", "pointer": check["pointer"], "expected": check["equals"], "found": found,
                           "actual": actual, "equal": equal})
            if not equal:
                issues.append("字段值或类型与预期不同:" + check["pointer"])
    return {"observation": "观察不一致" if issues else "观察一致", "issues": issues, "checks": checks}
