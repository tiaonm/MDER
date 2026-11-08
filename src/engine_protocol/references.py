# 引用身份与读取许可分开：原字节匹配不授予权限，签发／提交事实必须由可信M上下文提供。
"""Identity checks and read-grant checks using an explicit trusted M context.

There is no resolver, database lookup, global content store, current-time query,
or way to turn a matching content hash into permission. Issuance/commit facts
must be supplied by the authenticated M runtime, not copied from worker output.
"""

from dataclasses import dataclass
from datetime import datetime
from typing import Any, Mapping, TypedDict, TYPE_CHECKING, Literal

if TYPE_CHECKING:
    from .sources import SourceSpan

from .bindings import SnapshotBinding, JobBinding, ValidatedRecord, assert_binding, binding_dict
from .canonical import canonical_bytes, object_digest, sha256_bytes
from .errors import ErrorCode as E, fail
from .schema_registry import validate
from .versions import PROTOCOL_VERSION, SNAPSHOT_KEYS


# 引用有schema的对象，额外绑定对象种类、ID和规范字节身份。
class ObjectRef(SnapshotBinding):
    schema: str
    protocol_version: str
    object_kind: str
    object_id: str
    object_schema: str
    bytes: int
    sha256: str


# 引用快照内原内容字节；不含任意外部文件路径解析权限。
class ContentRef(SnapshotBinding):
    schema: str
    protocol_version: str
    content_id: str
    bytes: int
    sha256: str


# 工件还须绑定生产者及完整作业／尝试，不能与裸内容引用互换。
class ArtifactRef(JobBinding):
    schema: str
    protocol_version: str
    kind: str
    relative_path: str
    bytes: int
    sha256: str
    artifact_schema: str
    producer_id: str
    producer_version: str


# 许可列出精确source或artifact引用及期限；声明本身须在可信签发摘要集合中。
class ReadGrant(JobBinding):
    schema: str
    protocol_version: str
    id: str
    purpose: str
    source_refs: list[ContentRef]
    artifact_refs: list[ArtifactRef]
    issued_at: str
    expires_at: str


# 单文件必须回到来源清单对象，再闭合相对路径、大小及SHA。
class InventoryEntryRef(TypedDict):
    source_inventory_ref: ObjectRef
    path: str
    bytes: int
    sha256: str


# 事实集内局部记录身份，不是对全局同名节点的任意引用。
class LocalRecordRef(TypedDict):
    factset_id: str
    record_kind: Literal["node", "edge", "index", "diagnostic"]
    record_id: str


# 能定位到原字节区间的来源，用于支持可点开的源码证据。
class SourceSpanOrigin(TypedDict):
    kind: Literal["source_span"]
    span: "SourceSpan"


# 只有文件级来源时明确不伪造精确行／字节区间。
class SourceFileOrigin(TypedDict):
    kind: Literal["source_file"]
    content_ref: ContentRef
    path: str


# 派生事实需注明算法及前提记录，不把计算结果冒充直接观察。
class DerivedOrigin(TypedDict):
    kind: Literal["derived"]
    algorithm_ref: ObjectRef
    premise_refs: list[LocalRecordRef]


# 无法定位时保留原因与输入引用，不能补一段看似精确的源码位置。
class UnlocatedOrigin(TypedDict):
    kind: Literal["unlocated"]
    reason_code: str
    input_ref: ContentRef | ObjectRef


LocatedOrigin = SourceSpanOrigin | SourceFileOrigin | DerivedOrigin
DiagnosticOrigin = LocatedOrigin | UnlocatedOrigin


# 由可信调用者提供时钟、签发／提交集合及允许祖先快照；本库不自行查库或信任worker回执。
@dataclass(frozen=True)
class ReadContext:
    now_utc: str
    trusted_grant_digests: frozenset[str]
    committed_artifact_digests: frozenset[str]
    allowed_ancestor_snapshots: frozenset[tuple[str, str, str]]


# 核固定毫秒Z格式及真实日历，不读取系统当前时间；时钟观察由上层明确传入。
def utc_time(value: str) -> datetime:
    # Exact milliseconds/Z form, checked against a real calendar without reading a clock.
    if type(value) is not str or len(value) != 24 or not value.endswith("Z"):
        fail(E.SCHEMA_INVALID, "$time", "UTC milliseconds required")
    try:
        parsed = datetime.strptime(value, "%Y-%m-%dT%H:%M:%S.%fZ")
    except ValueError:
        fail(E.SCHEMA_INVALID, "$time", "invalid calendar time")
    if parsed.strftime("%Y-%m-%dT%H:%M:%S.") + f"{parsed.microsecond // 1000:03d}Z" != value:
        fail(E.SCHEMA_INVALID, "$time", "non-canonical UTC time")
    return parsed


# 先验引用schema，再核原字节类型、大小及SHA；成功仍不等于获得读取授权。
def verify_ref_bytes(reference: dict[str, Any], data: bytes) -> None:
    if reference.get("schema") not in ("se.object_ref/1", "se.content_ref/1", "se.artifact_ref/1"):
        fail(E.VERSION_UNSUPPORTED, "$ref", "unsupported reference type")
    validate(reference["schema"], reference)
    if type(data) is not bytes or len(data) != reference["bytes"] or sha256_bytes(data) != reference["sha256"]:
        fail(E.ARTIFACT_INTEGRITY, "$ref", "referenced bytes differ")


# 同时核对象种类／schema、快照绑定、实际对象ID和规范字节，不只比较SHA字段。
def verify_object_ref(reference: dict[str, Any], value: dict[str, Any], *, kind: str) -> ValidatedRecord:
    validate("se.object_ref/1", reference)
    if reference["object_kind"] != kind or reference["object_schema"] != value.get("schema"):
        fail(E.SCHEMA_INVALID, "$ref", "object kind/schema differs")
    record = validate(reference["object_schema"], value)
    assert_binding(reference, value, job=False)
    object_id = value.get("id", value.get("request_id", value.get("job_id")))
    if reference["object_id"] != object_id:
        fail(E.ARTIFACT_INTEGRITY, "$ref.object_id", "object identity differs")
    verify_ref_bytes(reference, canonical_bytes(value))
    return record


# 对已验对象构造确定引用，最后再验引用结构，不签发ReadGrant。
def make_object_ref(value: dict[str, Any], kind: str) -> ObjectRef:
    validate(value["schema"], value)
    object_id = value.get("id", value.get("request_id", value.get("job_id")))
    result = {
        "schema": "se.object_ref/1", "protocol_version": PROTOCOL_VERSION,
        **binding_dict(value, job=False), "object_kind": kind,
        "object_id": object_id, "object_schema": value["schema"],
        "bytes": len(canonical_bytes(value)), "sha256": object_digest(value),
    }
    validate("se.object_ref/1", result)
    return result


# 内容ID与快照绑定、原字节大小及SHA一起固定，不能由目录名推断内容版本。
def make_content_ref(binding: Mapping[str, str], content_id: str, data: bytes) -> ContentRef:
    result = {
        "schema": "se.content_ref/1", "protocol_version": PROTOCOL_VERSION,
        **binding_dict(binding, job=False), "content_id": content_id,
        "bytes": len(data), "sha256": sha256_bytes(data),
    }
    validate("se.content_ref/1", result)
    return result


# 按完整引用规范摘要去重；同一payload的重复引用不增加覆盖。
def assert_unique_references(references: list[dict[str, Any]]) -> None:
    identities = [object_digest(item) for item in references]
    if len(identities) != len(set(identities)):
        fail(E.SCHEMA_INVALID, "$refs", "duplicate reference")


# 许可必须同作业、确有M签发且处于[issued, expires)；来源许可与增量缓存用途不得混用。
def check_grant(grant: dict[str, Any], consumer: Mapping[str, str], context: ReadContext) -> None:
    validate("se.read_grant/1", grant)
    assert_binding(grant, consumer)
    if object_digest(grant) not in context.trusted_grant_digests:
        fail(E.REFERENCE_UNAUTHORIZED, "$grant", "no M issuance fact")
    issued = utc_time(grant["issued_at"])
    expires = utc_time(grant["expires_at"])
    now = utc_time(context.now_utc)
    if issued >= expires or now < issued or now >= expires:
        fail(E.REFERENCE_UNAUTHORIZED, "$grant", "grant not current")
    if grant["purpose"] == "source_input" and grant["artifact_refs"]:
        fail(E.REFERENCE_UNAUTHORIZED, "$grant", "source grant cannot grant artifacts")
    if grant["purpose"] == "incremental_cache" and grant["source_refs"]:
        fail(E.REFERENCE_UNAUTHORIZED, "$grant", "cache grant cannot expand sources")


# 先逐项核grant，再要求精确引用被列出；同SHA但跨工作区／项目仍拒绝。
# 祖先快照只对明确允许的增量缓存工件开放，且必须有M提交事实；worker自称已提交不算。
def require_read(reference: dict[str, Any], grants: list[dict[str, Any]], consumer: Mapping[str, str], context: ReadContext) -> None:
    schema = reference.get("schema")
    if schema not in ("se.content_ref/1", "se.artifact_ref/1"):
        fail(E.REFERENCE_UNAUTHORIZED, "$ref", "not a readable reference type")
    validate(schema, reference)
    digest = object_digest(reference)
    for grant in grants:
        check_grant(grant, consumer, context)
        field = "source_refs" if schema == "se.content_ref/1" else "artifact_refs"
        if not any(object_digest(item) == digest for item in grant[field]):
            continue
        if reference["workspace_id"] != consumer["workspace_id"] or reference["project_id"] != consumer["project_id"]:
            fail(E.SCOPE_MISMATCH, "$ref", "cross workspace/project read")
        snapshot = tuple(reference[k] for k in SNAPSHOT_KEYS)
        if reference["snapshot_id"] != consumer["snapshot_id"]:
            if grant["purpose"] != "incremental_cache" or snapshot not in context.allowed_ancestor_snapshots:
                fail(E.REFERENCE_UNAUTHORIZED, "$ref", "ancestor read not allowed")
        if schema == "se.content_ref/1":
            if grant["purpose"] != "source_input":
                fail(E.REFERENCE_UNAUTHORIZED, "$ref", "wrong source grant purpose")
        else:
            if grant["purpose"] != "incremental_cache":
                fail(E.REFERENCE_UNAUTHORIZED, "$ref", "wrong artifact grant purpose")
            if digest not in context.committed_artifact_digests:
                fail(E.ARTIFACT_UNCOMMITTED, "$ref", "no M commit fact")
        return
    fail(E.REFERENCE_UNAUTHORIZED, "$ref", "exact reference not granted")
