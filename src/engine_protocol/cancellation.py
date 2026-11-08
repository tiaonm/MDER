# 取消协议的纯数据与锁存逻辑；实际通道隔离、耐久事务、停止进程及收尾由M负责。
"""Cancellation data and checkpoints. No control-file I/O or process management."""

from dataclasses import dataclass
from typing import Any, Mapping, TypedDict

from .bindings import JobBinding, ValidatedRecord, assert_binding, binding_dict
from .canonical import object_digest
from .coverage import CoveragePlan
from .errors import ErrorCode as E, ProtocolError, fail
from .references import ObjectRef, ArtifactRef, utc_time, verify_object_ref
from .schema_registry import decode, validate
from .versions import PROTOCOL_VERSION


# 取消请求与准确作业／尝试绑定，不能用全局布尔取消另一个运行。
class CancelRequest(JobBinding):
    schema: str
    protocol_version: str
    request_id: str
    issued_at: str
    reason: str


# 记录完成／待做集合、最后工件及可选取消来源，不能只报告一个完成百分比。
class Checkpoint(JobBinding):
    schema: str
    protocol_version: str
    completed_unit_refs: list[str]
    pending_unit_refs: list[str]
    last_artifact_refs: list[ArtifactRef]
    cancel_request_ref: ObjectRef | None


# 按固定reason生成并核schema与时间格式，不在这里写控制文件或发信号。
def make_cancel_request(binding: Mapping[str, str], request_id: str, issued_at: str) -> CancelRequest:
    value = {
        "schema": "se.cancel_request/1", "protocol_version": PROTOCOL_VERSION,
        **binding_dict(binding), "request_id": request_id,
        "issued_at": issued_at, "reason": "cancel",
    }
    validate("se.cancel_request/1", value)
    utc_time(issued_at)
    return value


# 一旦接收有效取消，后续未读到控制字节不能清除；坏流使锁存器持续失效而不是恢复正常。
class CancellationLatch:
    """Consume M-supplied control bytes; absence never clears an accepted cancel.

    The caller owns the fixed read-only channel and supplies an explicit clock
    observation. This class cannot prove channel isolation or actual exit.
    """

    # 复制完整作业绑定，并把“未请求”和“通道已坏”作为两件独立状态。
    def __init__(self, binding: Mapping[str, str]):
        self._binding = binding_dict(binding)
        self._request: ValidatedRecord | None = None
        self._invalid = False

    # 只说明已接收有效请求，不证明worker停下或资源已回收。
    @property
    def requested(self) -> bool:
        return self._request is not None

    # 对外返回冻结请求的副本，调用方不能修改已锁存身份。
    @property
    def request(self) -> dict[str, Any] | None:
        return self._request.as_dict() if self._request is not None else None

    # 任何协议错误都会锁存_invalid，不能忽略一次坏取消再继续读好流。
    def observe(self, control_bytes: bytes | None, *, now_utc: str) -> bool:
        try:
            if self._invalid:
                fail(E.SCHEMA_INVALID, "$cancel", "control channel invalidated")
            return self._observe(control_bytes, now_utc=now_utc)
        except ProtocolError:
            self._invalid = True
            raise

    # 核规范请求、同作业及非未来时间；已锁存请求若换成另一个摘要则拒绝替换。
    def _observe(self, control_bytes: bytes | None, *, now_utc: str) -> bool:
        now = utc_time(now_utc)
        if control_bytes is None:
            return self.requested
        request = decode("se.cancel_request/1", control_bytes)
        value = request.as_dict()
        assert_binding(value, self._binding)
        if utc_time(value["issued_at"]) > now:
            fail(E.SCHEMA_INVALID, "$cancel", "cancel timestamp is in future")
        if self._request is not None and self._request.sha256 != request.sha256:
            fail(E.ARTIFACT_INTEGRITY, "$cancel", "latched cancellation was replaced")
        self._request = request
        return True


# done和pending必须互斥且闭合到既定单元；not_run不能伪装成已关闭。
# 最后工件及取消引用都须同作业，取消对象还需M实际事实支持。
def validate_checkpoint(
    checkpoint: dict[str, Any], job: Mapping[str, str], plan: CoveragePlan, *,
    cancel_request: dict[str, Any] | None = None,
    coverage: dict[str, Any] | None = None,
) -> ValidatedRecord:
    record = validate("se.checkpoint/1", checkpoint)
    assert_binding(checkpoint, job)
    assert_binding(checkpoint, plan.binding)
    done, pending = set(checkpoint["completed_unit_refs"]), set(checkpoint["pending_unit_refs"])
    if done & pending or done | pending != set(plan.units):
        fail(E.ARTIFACT_INTEGRITY, "$checkpoint", "unit partition not closed")
    if coverage is not None:
        known_closed = {item["unit_id"] for item in coverage["unit_records"] if item["disposition"] != "included" or item["processing_state"] in ("complete", "partial", "failed")}
        if not done <= known_closed:
            fail(E.ARTIFACT_INTEGRITY, "$checkpoint", "not_run units fabricated as closed")
    for reference in checkpoint["last_artifact_refs"]:
        assert_binding(reference, job)
    reference = checkpoint["cancel_request_ref"]
    if reference is not None:
        if cancel_request is None:
            fail(E.REFERENCE_UNAUTHORIZED, "$checkpoint.cancel", "no M cancellation fact")
        assert_binding(cancel_request, job)
        verify_object_ref(reference, cancel_request, kind="cancel_request")
    return record


# 仅返回下一状态与处置意见，不写数据库或证据目录。
@dataclass(frozen=True)
class FinalizationDecision:
    next_state: str
    disposition: str


# 供未来耐久CAS事务内部求值：取消先锁存则拒绝正常提交，已提交后取消只回already_finalized。
# 这不是CAS事务或真实退出实现，worker不能拿纯函数返回值自行证明收尾。
def finalization_decision(state: str, event: str) -> FinalizationDecision:
    """Pure transition to use INSIDE M's future durable/CAS transaction.

    This does not implement that transaction, locks, filesystem commit or
    restart recovery. A worker cannot use it to attest its own cleanup.
    """
    if state not in ("open", "cancel_requested", "committed") or event not in ("request_cancel", "normal_commit"):
        fail(E.SCHEMA_INVALID, "$finalization", "unknown state/event")
    if event == "request_cancel":
        if state == "committed":
            return FinalizationDecision(state, "already_finalized")
        return FinalizationDecision("cancel_requested", "accepted" if state == "open" else "already_requested")
    if state == "cancel_requested":
        return FinalizationDecision(state, "reject_normal_commit")
    return FinalizationDecision("committed", "commit_permitted" if state == "open" else "already_finalized")
