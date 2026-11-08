# 字典约束层核对象字段及允许的状态边形状；真实停止、已提交证据等事实由owner事务内解析。
"""D2 writes remain closed except for the frozen core fields and owner paths."""
from datetime import datetime
import hashlib
import json
from pathlib import Path
from uuid import UUID, uuid4

from .d2_common import D2Error, canonical, utcnow

CONTRACT_ROOT = Path(__file__).resolve().parents[2] / "contracts"
DICTIONARY = json.loads((CONTRACT_ROOT / "core_dictionary.v0.json").read_text(encoding="utf-8-sig"))
OBJECTS = {obj["object_name"]: obj for obj in DICTIONARY["objects"]}
STATE_CONTRACT = json.loads((CONTRACT_ROOT / "state_contract.v0.json").read_text(encoding="utf-8-sig"))
TRANSITIONS = {item["id"]: item for item in STATE_CONTRACT["transitions"]}
STATE_ENUMS = {item["field"]: frozenset(item["values"])
    for item in STATE_CONTRACT["dimensions"].values() if "field" in item and "values" in item}
EXECUTION_TERMINALS = frozenset(STATE_CONTRACT["dimensions"]["execution"]["normal_terminal"])
D2_EDGES = frozenset({"EXQ_preparing", "EXP_running", "EXR_collect", "EXC_complete",
    "EXRUN_preparing", "EXRUN_running", "EXRUN_collecting", "CL_need", "CL_done"})


# 只产生规范UUID字符串；对象归属仍由明确workspace／scope上下文绑定。
def uid():
    return str(uuid4())


# 要求标准字符串往返完全相等，不接受非规范大小写或宽松UUID别名。
def valid_uuid(value):
    try:
        return type(value) is str and str(UUID(value)) == value
    except (ValueError, TypeError, AttributeError):
        return False


# 字段必须与冻结字典完全相等，writer需具名允许；必填、类型、状态枚举与Scope单一锚点均检查。
def validate(kind, body, owner):
    spec = OBJECTS.get(kind)
    if spec is None or owner not in spec["allowed_writers"]:
        raise D2Error("OBJECT_WRITER_DENIED")
    fields = {field["name"]: field for field in spec["fields"]}
    if set(body) != set(fields):
        raise D2Error("CORE_FIELDS_INVALID")
    for name, field in fields.items():
        value = body[name]
        if value is None:
            if field["required"]:
                raise D2Error("CORE_REQUIRED_FIELD_MISSING")
            continue
        pg = field["postgresql_type"]
        good = True
        if pg == "uuid":
            good = valid_uuid(value)
        elif pg == "bigint":
            good = type(value) is int and value >= 0
        elif pg == "text":
            good = type(value) is str and bool(value)
        elif pg == "timestamptz":
            try:
                good = type(value) is str and datetime.fromisoformat(value).utcoffset() is not None
            except ValueError:
                good = False
        elif pg == "jsonb":
            try:
                canonical(value)
            except (TypeError, ValueError):
                good = False
        if not good:
            raise D2Error("CORE_FIELD_TYPE_INVALID")
        if name in STATE_ENUMS and value not in STATE_ENUMS[name]:
            raise D2Error("CORE_STATE_ENUM_INVALID")
        if name in {"row_version", "revision", "attempt_no"} and (type(value) is not int or value < 1):
            raise D2Error("CORE_POSITIVE_VERSION_REQUIRED")
    if kind == "Scope" and not ((body["scope_kind"] == "project" and body["project_id"] and not body["asset_group_id"])
                                or (body["scope_kind"] == "asset_group" and body["asset_group_id"] and not body["project_id"])):
        raise D2Error("SCOPE_ANCHOR_INVALID")
    return body


# 限制D2开放边及每边最小写集，禁止不可变字段、set-once重写及终态重开。
# 本函数不接调用方布尔就证明停止；调用方仍须同事务核签名事实、真实子成员与提交结果后CAS。
def assert_transition(kind, before, edge, changes):
    """Close D2 mutation to selected frozen edges and fields.

    This checks the edge shape, not its factual guard. The owner repository must
    resolve signed execution/cleanup, committed bytes and real child membership
    under the same transaction before invoking this helper and doing its CAS.
    """
    if kind not in {"Run", "Task", "Attempt", "ExecutionOperation"}:
        raise D2Error("D2_TRANSITION_SUBJECT_DENIED")
    if not isinstance(changes, dict) or not changes:
        raise D2Error("D2_TRANSITION_FIELDS_DENIED")
    spec = OBJECTS[kind]
    owner = "supervisor" if kind == "ExecutionOperation" else "orchestrator"
    validate(kind, before, owner)
    fields = {item["name"]: item for item in spec["fields"]}
    if set(changes) - set(fields) or "row_version" in changes:
        raise D2Error("D2_TRANSITION_FIELDS_DENIED")
    for name, value in changes.items():
        if fields[name]["mutability"] == "immutable" and before[name] != value:
            raise D2Error("CORE_IMMUTABLE_FIELD")
        if fields[name]["mutability"] == "cas_set_once" and before[name] is not None and before[name] != value:
            raise D2Error("CORE_SET_ONCE_FIELD")
    if (before.get("execution_state") in EXECUTION_TERMINALS
            and changes.get("execution_state", before["execution_state"]) != before["execution_state"]):
        raise D2Error("D2_TERMINAL_REOPEN_DENIED")

    # ExecutionOperation只镜像允许的监督回执字段，不与编排器争夺Run／Task状态写权。
    if edge == "supervisor_receipt":
        if kind != "ExecutionOperation":
            raise D2Error("D2_TRANSITION_SUBJECT_DENIED")
        allowed = {"execution_state", "run_handle", "start_acknowledged_at", "confirmed_ended_at",
            "provider_state_raw", "last_queried_at"}
        if set(changes) - allowed:
            raise D2Error("D2_TRANSITION_FIELDS_DENIED")
        if (before["execution_state"], changes.get("execution_state")) not in {
                ("preparing", "collecting"), ("collecting", "completed")}:
            raise D2Error("D2_OPERATION_MIRROR_STATE_INVALID")
    else:
        if edge not in D2_EDGES or kind == "ExecutionOperation":
            raise D2Error("D2_TRANSITION_NOT_OPEN")
        transition = TRANSITIONS[edge]
        subject = kind.casefold()
        if subject not in transition["subject_kinds"]:
            raise D2Error("D2_TRANSITION_SUBJECT_DENIED")
        field = "cleanup_state" if transition["dimension"] == "cleanup" else "execution_state"
        if before[field] not in transition["from"] or changes.get(field) != transition["to"]:
            raise D2Error("D2_TRANSITION_STATE_INVALID")
        allowed = {field}
        if edge == "EXQ_preparing":
            if kind == "Attempt":
                allowed |= {"active_grant_id", "job_lease_ref"}
            elif kind == "Task":
                allowed.add("active_attempt_id")
        elif edge == "EXP_running" and kind == "Attempt":
            allowed.add("started_at")
        elif edge == "EXC_complete":
            allowed.add("ended_at")
            if kind == "Attempt":
                allowed.add("completion_manifest_ref")
        if set(changes) - allowed:
            raise D2Error("D2_TRANSITION_FIELDS_DENIED")
    for name in {"started_at", "ended_at", "confirmed_ended_at"} & set(changes):
        if before.get(name) is not None and before[name] != changes[name]:
            raise D2Error("D2_NORMAL_FACT_REWRITE_DENIED")
    validate(kind, {**before, **changes, "row_version": before["row_version"] + 1}, owner)


# 按冻结字典显式解析值和字面默认，未知字段／未解析值直接拒绝，不能随意补None。
# workspace／scope必须匹配调用上下文；未提供摘要时从其余规范内容派生，再做整对象验证。
def core(object_kind, owner, workspace_context_id, scope_context_id, **values):
    kind = object_kind
    spec = OBJECTS[kind]
    if set(values) - {field["name"] for field in spec["fields"]}:
        raise D2Error("CORE_FIELDS_INVALID")
    if (values.get("workspace_id", workspace_context_id) != workspace_context_id
            or values.get("scope_id", scope_context_id) != scope_context_id):
        raise D2Error("CORE_SCOPE_CONTEXT_MISMATCH")
    result = {}
    for field in spec["fields"]:
        name = field["name"]
        if name in values:
            result[name] = values[name]
        elif name == "workspace_id":
            result[name] = workspace_context_id
        elif name == "scope_id":
            result[name] = scope_context_id
        elif name == "created_at":
            result[name] = utcnow()
        elif name == "created_by":
            result[name] = owner
        elif name in spec["primary_key"]:
            result[name] = uid()
        elif field.get("default", {}).get("kind") == "literal":
            result[name] = field["default"]["value"]
        elif name == "content_digest":
            result[name] = "pending"
        else:
            raise D2Error("CORE_VALUE_NOT_RESOLVED:" + name)
    if "content_digest" in result and "content_digest" not in values:
        result["content_digest"] = hashlib.sha256(canonical({k:v for k,v in result.items() if k != "content_digest"})).hexdigest()
    return validate(kind, result, owner)
