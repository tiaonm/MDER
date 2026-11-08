# 类型声明不自动验证；冻结记录只证明结构与摘要，不证明授权或语义验收。
"""Public exact type declarations and immutable, schema-validated records.

TypedDict declarations are static types, not constructors granting validation.
Use schema_registry.validate/decode plus the relevant contextual validator.
"""

from dataclasses import dataclass
from types import MappingProxyType
from typing import Any, Mapping, TypedDict

from .canonical import object_digest
from .errors import ErrorCode as E, fail
from .versions import JOB_KEYS, SNAPSHOT_KEYS


# 工作区、项目、快照组成最小来源身份，不能只携同名项目ID。
class SnapshotBinding(TypedDict):
    workspace_id: str
    project_id: str
    snapshot_id: str


# 在快照基础上增加运行、作业、尝试及manifest摘要，防止跨尝试复用工件。
class JobBinding(SnapshotBinding):
    run_id: str
    job_id: str
    attempt_id: str
    manifest_sha256: str


# 递归把dict变只读映射、list变tuple，防止验证后的嵌套内容又被修改。
def _freeze(value: Any) -> Any:
    if type(value) is dict:
        return MappingProxyType({k: _freeze(v) for k, v in value.items()})
    if type(value) is list:
        return tuple(_freeze(v) for v in value)
    return value


# 输出独立可序列化副本；外部修改副本不会改变ValidatedRecord。
def _thaw(value: Any) -> Any:
    if isinstance(value, Mapping):
        return {k: _thaw(v) for k, v in value.items()}
    if type(value) is tuple:
        return [_thaw(v) for v in value]
    return value


# 结构验证的不可变载体，schema_id及SHA与payload一起留存，不充当权限凭证。
@dataclass(frozen=True)
class ValidatedRecord:
    """An immutable structural result, NOT authorization or semantic acceptance."""

    schema_id: str
    payload: Mapping[str, Any]
    sha256: str

    # 允许按字段读取冻结payload，嵌套容器仍不可变。
    def __getitem__(self, key: str) -> Any:
        return self.payload[key]

    # 向调用方交可修改副本，不泄露内部只读对象供原地变更。
    def as_dict(self) -> dict[str, Any]:
        return _thaw(self.payload)


# 由已经做结构校验的路径调用；本函数自身不代替schema_registry.validate。
def freeze_validated(schema_id: str, value: dict[str, Any]) -> ValidatedRecord:
    return ValidatedRecord(schema_id, _freeze(value), object_digest(value))


# 按job或snapshot的完整键集逐一相等比较，缺失及类型错误均视作用域不符。
def assert_binding(value: Mapping[str, Any], expected: Mapping[str, Any], *, job: bool = True) -> None:
    for key in JOB_KEYS if job else SNAPSHOT_KEYS:
        if key not in value or key not in expected or type(value[key]) is not str:
            fail(E.SCOPE_MISMATCH, f"$.{key}", "missing binding")
        if value[key] != expected[key]:
            fail(E.SCOPE_MISMATCH, f"$.{key}", "binding differs")


# 从较大对象提取封闭绑定字段，不夹带调用方任意额外属性。
def binding_dict(value: Mapping[str, Any], *, job: bool = True) -> dict[str, str]:
    keys = JOB_KEYS if job else SNAPSHOT_KEYS
    if any(k not in value or type(value[k]) is not str for k in keys):
        fail(E.SCOPE_MISMATCH, "$", "incomplete binding")
    return {key: value[key] for key in keys}
