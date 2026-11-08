# 不可变结构记录与类型化身份种子；构造记录本身并不是准入或授权令牌。
"""Immutable structural records, explicit typed identity seeds, no authorization."""

from collections.abc import Mapping
from dataclasses import dataclass
from types import MappingProxyType
from typing import TypeAlias, TypedDict, Protocol

from ..canonical import canonical_bytes as _canonical, loads_canonical as _loads
from ..canonical import sha256_bytes
from ..errors import ProtocolError as B1ProtocolError
from .errors import SemanticErrorCode as E, fail, from_b1

JSONValue: TypeAlias = type(None) | bool | int | str | list["JSONValue"] | dict[str, "JSONValue"]


class Snapshot(TypedDict):
    workspace_id: str
    project_id: str
    snapshot_id: str


class Attempt(Snapshot):
    run_id: str
    job_id: str
    attempt_id: str
    manifest_sha256: str


class Producer(TypedDict):
    id: str
    version: str
    protocol_version: str


class RefValue(TypedDict):
    family: str
    object: dict[str, JSONValue]


# 复用B1有界规范编码并转换局部错误词汇，不引入第二套隐式编码。
def canonical(value: object, *, limit: int = 1_048_576) -> bytes:
    try:
        return _canonical(value, max_bytes=limit)
    except B1ProtocolError as error:
        raise from_b1(error) from error


def parse(data: bytes, *, limit: int = 1_048_576) -> JSONValue:
    try:
        return _loads(data, max_bytes=limit)
    except B1ProtocolError as error:
        raise from_b1(error) from error


def digest(value: object) -> str:
    return sha256_bytes(canonical(value, limit=16_777_216))


def _freeze(value: JSONValue) -> object:
    if type(value) is dict:
        return MappingProxyType({k: _freeze(v) for k, v in value.items()})
    if type(value) is list:
        return tuple(_freeze(v) for v in value)
    return value


def _thaw(value: object) -> JSONValue:
    if isinstance(value, Mapping):
        return {k: _thaw(v) for k, v in value.items()}
    if type(value) is tuple:
        return [_thaw(v) for v in value]
    if value is None or type(value) in (bool, int, str):
        return value
    fail(E.SCHEMA_INVALID, "$record", "non-JSON immutable payload")


@dataclass(frozen=True, init=False)
class SemanticRecord:
    schema_id: str
    payload: Mapping[str, object]
    sha256: str

    # 先核payload摘要再深层冻结，调用者后续改原字典不改变保存记录；schema语义仍须checked。
    def __init__(self, schema_id: str, payload: Mapping[str, JSONValue], sha256: str):
        # Constructor is structural storage, never a validation or authority token.
        data = dict(payload)
        if digest(data) != sha256:
            fail(E.ARTIFACT_INTEGRITY, "$record", "payload digest differs")
        object.__setattr__(self, "schema_id", schema_id)
        object.__setattr__(self, "payload", _freeze(data))
        object.__setattr__(self, "sha256", sha256)

    def __getitem__(self, key: str) -> object:
        return self.payload[key]

    def as_dict(self) -> dict[str, JSONValue]:
        return _thaw(self.payload)


RecordLike: TypeAlias = SemanticRecord | dict[str, JSONValue]


def payload(value: RecordLike) -> dict[str, JSONValue]:
    if isinstance(value, SemanticRecord):
        return value.as_dict()
    if type(value) is not dict:
        fail(E.SCHEMA_INVALID, "$record", "expected closed wire object")
    return value


# 即使收到SemanticRecord也重新沿固定schema验证，不因类型名而跳过验证。
def checked(value: RecordLike, schema: str | None = None) -> SemanticRecord:
    from .schema_registry import validate
    data = payload(value)
    sid = schema or data.get("schema")
    if type(sid) is not str:
        fail(E.SCHEMA_INVALID, "$schema", "schema required")
    return validate(sid, data)


# 可选只比快照三元组；默认还核run／job／attempt和manifest，不能把旧attempt误认当前执行。
def binding_equal(actual: object, expected: object, *, snapshot: bool = False) -> None:
    keys = ("workspace_id", "project_id", "snapshot_id")
    if not snapshot:
        keys += ("run_id", "job_id", "attempt_id", "manifest_sha256")
    if not isinstance(actual, Mapping) or not isinstance(expected, Mapping):
        fail(E.SCOPE_MISMATCH, "$binding", "binding missing")
    if any(type(actual.get(k)) is not str or actual.get(k) != expected.get(k) for k in keys):
        fail(E.SCOPE_MISMATCH, "$binding", "binding differs")


# 受支持记录种类与完整身份种子共同派生ID，不由展示名称作为主键。
def canonical_record_id(seed: RecordLike) -> str:
    from .schema_registry import validate_support
    data = payload(seed)
    validate_support("RecordIdentitySeed", data)
    from .versions import FACT_KINDS
    kind = data["record_kind"]
    if kind not in FACT_KINDS:
        fail(E.VERSION_UNSUPPORTED, "$identity", "unknown record kind")
    return kind + "." + digest(data)


# 摘要排除factset_id以避免身份自循环，其余已验证seed字段均参与绑定。
def scope_seed_digest(seed: RecordLike) -> str:
    data = checked(seed, "se.semantic_scope_seed/1").as_dict()
    del data["factset_id"]
    return digest(data)


class BoundedReader(Protocol):
    def __call__(self, reference: RecordLike | RefValue, max_bytes: int) -> bytes: ...
