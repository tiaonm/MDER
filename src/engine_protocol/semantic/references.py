# 精确字节身份与当前管理grants分开；知道摘要或路径本身不授予读取权限。
"""Exact byte identities and current M grants, never hash-as-authorization."""

from dataclasses import dataclass
from collections.abc import Mapping
from .errors import SemanticErrorCode as E, fail, from_b1
from .records import (Attempt, Snapshot, Producer, RefValue, RecordLike, SemanticRecord,
                      payload, checked, binding_equal, canonical, digest, sha256_bytes)
from .schema_registry import validate, validate_support
from .versions import PROTOCOL_VERSION
from ..references import utc_time
from ..schema_registry import validate as b1_validate
from ..errors import ProtocolError as B1ProtocolError


@dataclass(frozen=True)
class TrustedAdmissionContext:
    now_utc: str
    current_binding: Attempt
    trusted_plan_digests: frozenset[str] = frozenset()
    trusted_capability_digests: frozenset[str] = frozenset()
    trusted_deviation_digests: frozenset[str] = frozenset()
    trusted_license_digests: frozenset[str] = frozenset()
    allowed_model_digests: frozenset[str] = frozenset()
    withdrawn_model_digests: frozenset[str] = frozenset()
    trusted_grant_digests: frozenset[str] = frozenset()
    committed_artifact_digests: frozenset[str] = frozenset()
    allowed_ancestor_snapshots: frozenset[tuple[str, str, str]] = frozenset()

    # 复制绑定并冻结批准集合，避免上下文建立后由外部可变对象改变授权范围。
    def __post_init__(self):
        # Trusted host owns issuance. Copy binding so a caller cannot mutate scope later.
        from types import MappingProxyType
        validate_support("Attempt", dict(self.current_binding))
        validate_support("UTC", self.now_utc)
        for name in ("trusted_plan_digests", "trusted_capability_digests", "trusted_deviation_digests",
                     "trusted_license_digests", "allowed_model_digests", "withdrawn_model_digests",
                     "trusted_grant_digests", "committed_artifact_digests"):
            values = frozenset(getattr(self, name))
            for value in values:
                validate_support("Digest", value)
            object.__setattr__(self, name, values)
        object.__setattr__(self, "allowed_ancestor_snapshots", frozenset(tuple(x) for x in self.allowed_ancestor_snapshots))
        object.__setattr__(self, "current_binding", MappingProxyType(dict(self.current_binding)))


# 只包装明确支持的B1／B2族并核封闭Ref形状，不靠schema猜新族。
def wrap_ref(value: RecordLike, family: str | None = None) -> RefValue:
    data = payload(value)
    families = {"se.object_ref/1": "b1_object", "se.artifact_ref/1": "b1_artifact",
                "se.content_ref/1": "b1_content", "se.semantic_object_ref/1": "b2_object",
                "se.semantic_artifact_ref/1": "b2_artifact"}
    actual = families.get(data.get("schema"))
    if actual is None or family not in (None, actual):
        fail(E.VERSION_UNSUPPORTED, "$ref", "unsupported reference family")
    result = {"family": actual, "object": data}
    validate_support("Ref", result)
    return result


def reference(value: RecordLike | RefValue) -> RefValue:
    if isinstance(value, SemanticRecord):
        return wrap_ref(value)
    if type(value) is not dict:
        fail(E.SCHEMA_INVALID, "$ref", "reference object required")
    validate_support("Ref", value)
    return value


def ref_key(value: RecordLike | RefValue) -> str:
    return digest(reference(value))


def ref_scope(value: RecordLike | RefValue) -> Mapping[str, object]:
    obj = reference(value)["object"]
    if "scope" in obj:
        scope = obj["scope"]
        return scope["snapshot"] if scope["kind"] == "snapshot" else scope["binding"]
    return obj.get("binding", obj)


# 同项目且快照获准、精确引用在有效当前grant中才可读；非B1内容还须有受信提交事实。
def require_read(ref: RecordLike | RefValue, *, grants: tuple[RecordLike, ...],
                 context: TrustedAdmissionContext) -> None:
    target = reference(ref)
    scope = ref_scope(target)
    current = context.current_binding
    if any(scope.get(k) != current[k] for k in ("workspace_id", "project_id")):
        fail(E.SCOPE_MISMATCH, "$ref", "cross workspace/project")
    snapshot = tuple(scope[k] for k in ("workspace_id", "project_id", "snapshot_id"))
    if scope["snapshot_id"] != current["snapshot_id"] and snapshot not in context.allowed_ancestor_snapshots:
        fail(E.REFERENCE_UNAUTHORIZED, "$ref", "ancestor not approved")
    key = digest(target)
    now = utc_time(context.now_utc)
    authorized = False
    for item in grants:
        grant = checked(item, "se.semantic_read_grant/1").as_dict()
        binding_equal(grant["binding"], current)
        if digest(grant) not in context.trusted_grant_digests:
            continue
        if not utc_time(grant["issued_at"]) <= now < utc_time(grant["expires_at"]):
            continue
        if utc_time(grant["issued_at"]) >= utc_time(grant["expires_at"]):
            continue
        if key in {digest(x) for x in grant["allowed_refs"]}:
            authorized = True
            break
    if not authorized:
        fail(E.REFERENCE_UNAUTHORIZED, "$ref", "no exact current M grant")
    if target["family"] != "b1_content" and key not in context.committed_artifact_digests:
        fail(E.ARTIFACT_UNCOMMITTED, "$ref", "reference has no trusted commit fact")


# 外部记录除根引用获准，还要求记录种类许可；本地引用的存在与范围在证据闭合层继续核。
def require_record_read(ref: RecordLike, *, grants: tuple[RecordLike, ...],
                        context: TrustedAdmissionContext) -> SemanticRecord:
    record = checked(ref, "se.semantic_record_ref/1")
    row = record.as_dict()
    if row["variant"] == "local":
        return record
    target = row["target"]
    external = target["header_ref"] if row["variant"] == "external" else target["header_artifact_ref"]
    require_read(external, grants=grants, context=context)
    if row["variant"] == "legacy_b1":
        require_read(target["factset_ref"], grants=grants, context=context)
    kind = target.get("record_kind", target.get("record_ref", {}).get("record_kind"))
    permitted = False
    for raw in grants:
        grant = checked(raw, "se.semantic_read_grant/1").as_dict()
        if (digest(grant) in context.trusted_grant_digests and kind in grant["allowed_record_kinds"]
                and digest(reference(external)) in {digest(x) for x in grant["allowed_refs"]}
                and utc_time(grant["issued_at"]) <= utc_time(context.now_utc) < utc_time(grant["expires_at"])):
            binding_equal(grant["binding"], context.current_binding)
            permitted = True
    if not permitted:
        fail(E.REFERENCE_UNAUTHORIZED, "$record_ref", "record kind not granted")
    return record


# 核实际bytes类型、长度和SHA，不把相同声明字符串当成原件一致。
def verify_ref_bytes(ref: RecordLike | RefValue, data: bytes) -> None:
    obj = reference(ref)["object"]
    if type(data) is not bytes or len(data) != obj["bytes"] or sha256_bytes(data) != obj["sha256"]:
        fail(E.ARTIFACT_INTEGRITY, "$ref", "exact bytes differ")


# 原字节、对象ID、schema及scope分别闭合，族不同走各自固定版本验证。
def verify_record_ref(ref: RefValue, value: RecordLike) -> None:
    """Pair an object reference with the actual validated body, including scope/ID."""
    target = reference(ref)
    data = payload(value)
    verify_ref_bytes(target, canonical(data, limit=16_777_216 if target["family"] == "b1_object" else 1_048_576))
    obj = target["object"]
    if target["family"] == "b2_object":
        checked(data, obj["object_schema"])
        scope = data.get("binding", data.get("snapshot"))
        binding_equal(ref_scope(target), scope, snapshot=obj["scope"]["kind"] == "snapshot")
        if obj["object_id"] != data.get("id", data.get("factset_id")):
            fail(E.ARTIFACT_INTEGRITY, "$ref", "object ID differs")
    elif target["family"] == "b1_object":
        try:
            b1_validate(obj["object_schema"], data)
        except B1ProtocolError as error:
            raise from_b1(error) from error
        binding_equal(obj, data, snapshot=True)
        if obj["object_id"] != data.get("id"):
            fail(E.ARTIFACT_INTEGRITY, "$legacy", "legacy object ID differs")
    elif target["family"] == "b2_artifact":
        checked(data, obj["artifact_schema"])
        binding_equal(obj["binding"], data.get("binding"))
    else:
        fail(E.SCHEMA_INVALID, "$ref", "document reference required")
    if obj.get("object_schema", obj.get("artifact_schema")) != data.get("schema"):
        fail(E.ARTIFACT_INTEGRITY, "$ref", "object schema differs")


# 从已核记录规范字节创建引用，scope必须与实际记录匹配，生产者信息仍按既定schema校验。
def make_object_ref(record: RecordLike, *, scope: dict, producer: Producer) -> SemanticRecord:
    value = checked(record).as_dict()
    validate_support("Scope", scope)
    expected = value.get("binding", value.get("snapshot"))
    binding_equal(scope.get("binding", scope.get("snapshot")), expected, snapshot=scope["kind"] == "snapshot")
    data = canonical(value)
    return validate("se.semantic_object_ref/1", {
        "schema": "se.semantic_object_ref/1", "protocol_version": PROTOCOL_VERSION,
        "scope": scope, "object_kind": value["schema"].split("/")[0].removeprefix("se.semantic_"),
        "object_id": value.get("id", value.get("factset_id")), "object_schema": value["schema"],
        "bytes": len(data), "sha256": sha256_bytes(data), "producer": dict(producer)})


# 产物引用的大小摘要来自实际data；构造引用并不代表该产物已提交。
def make_artifact_ref(*, binding: Attempt, kind: str, relative_path: str, data: bytes,
                      artifact_schema: str, producer: Producer) -> SemanticRecord:
    if type(data) is not bytes:
        fail(E.SCHEMA_INVALID, "$artifact", "bytes required")
    return validate("se.semantic_artifact_ref/1", {
        "schema": "se.semantic_artifact_ref/1", "protocol_version": PROTOCOL_VERSION,
        "binding": dict(binding), "kind": kind, "relative_path": relative_path,
        "bytes": len(data), "sha256": sha256_bytes(data), "artifact_schema": artifact_schema,
        "producer": dict(producer)})
