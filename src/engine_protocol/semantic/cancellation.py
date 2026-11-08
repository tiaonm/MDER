# 停止锁存及暂存资格的纯决策层，不发送信号、不提交事务、不实现接管恢复。
"""Latched stops and staging decisions; no stop/commit/restart implementation."""

from dataclasses import dataclass
from types import MappingProxyType
from ..references import utc_time
from .records import Attempt, RecordLike, checked, digest, binding_equal, canonical
from .schema_registry import validate_support
from .references import RefValue, reference, ref_scope
from .coverage import PopulationMaterial
from .errors import SemanticErrorCode as E, fail


class SemanticCancellationLatch:
    def __init__(self, *, binding: Attempt):
        validate_support("Attempt", dict(binding))
        self._binding = dict(binding)
        self._request = None

    @property
    def latched(self) -> bool:
        return self._request is not None

    # 取消必须属于同attempt且不能来自未来，首次锁存后摘要不可替换；重复相同请求可接受。
    def observe(self, request: RecordLike, *, now_utc: str) -> bool:
        rec = checked(request, "se.semantic_cancel_request/1")
        row = rec.as_dict()
        binding_equal(row["binding"], self._binding)
        if utc_time(row["requested_at"]) > utc_time(now_utc):
            fail(E.STATE_INVALID, "$cancel", "future cancellation request")
        if self._request is not None and self._request.sha256 != rec.sha256:
            fail(E.STATE_INVALID, "$cancel", "cancel identity/nonce changed after latch")
        self._request = rec
        return True


# 取消／期限与真实计数快照不能被换名丢失，已知各处理单元必须按固定状态完整分区。
def validate_checkpoint(checkpoint: RecordLike, *, population: PopulationMaterial,
                         latch: SemanticCancellationLatch, counters: tuple[dict, ...]):
    rec = checked(checkpoint, "se.semantic_checkpoint/1")
    row = rec.as_dict()
    pop = checked(population.document, "se.semantic_population_revision/1")
    binding_equal(row["binding"], pop["binding"])
    binding_equal(row["binding"], latch._binding)
    from .references import verify_record_ref
    verify_record_ref(row["population_ref"], pop)
    if latch.latched and (not row["cancel_observed"] or row["stop_reason"] not in ("cancelled", "user_cancel", "platform_shutdown", "supervisor_deadline")):
        fail(E.CANCELLED, "$checkpoint", "latched control stop reason was lost")
    if row["cancel_observed"] and not latch.latched:
        fail(E.STATE_INVALID, "$checkpoint", "checkpoint claims unobserved cancellation")
    if row["deadline_observed"] and row["stop_reason"] not in ("job_deadline", "supervisor_deadline"):
        fail(E.STATE_INVALID, "$checkpoint", "deadline relabelled as another limit")
    if canonical(row["counter_snapshot"]) != canonical(list(counters)):
        fail(E.STATE_INVALID, "$checkpoint", "counter observations differ")
    for counter in counters:
        validate_support("Counter", counter)
    seen = set()
    states = {}
    for unit in population.units:
        if unit.record_id is not None:
            if unit.record_id in states and states[unit.record_id] != unit.processing_state:
                fail(E.STATE_INVALID, "$checkpoint", "population state disagreement")
            states[unit.record_id] = unit.processing_state
    for field, state in (("completed_refs", "complete"), ("partial_refs", "partial"),
                         ("failed_refs", "failed"), ("not_run_refs", "not_run")):
        for ref in row[field]:
            rr = checked(ref, "se.semantic_record_ref/1").as_dict()
            if rr["variant"] != "local":
                fail(E.STATE_INVALID, "$checkpoint", "checkpoint population must be local")
            rid = rr["target"]["record_id"]
            if rid in seen or states.get(rid) != state:
                fail(E.STATE_INVALID, "$checkpoint", "duplicate/wrong population state")
            seen.add(rid)
    if seen != set(states):
        fail(E.STATE_INVALID, "$checkpoint", "known unprocessed units missing")
    return rec


# 管理侧显式传入实际退出、证据及清理引用，未知保持None而不补成成功。
@dataclass(frozen=True)
class FinalizationContext:
    job_ref: RefValue
    current_cancel_latched: bool
    deadline_observed: bool
    worker_exit_code: int | None
    os_exit_observed: bool | None
    evidence_verified: bool
    cleanup_observation_refs: tuple[RefValue, ...]
    current_attempt_binding: Attempt

    def __post_init__(self):
        object.__setattr__(self, "current_attempt_binding", MappingProxyType(dict(self.current_attempt_binding)))


@dataclass(frozen=True)
class StagingDecision:
    eligible: bool
    reason_codes: tuple[str, ...]
    input_digests: tuple[str, ...]
    commit_authorized: bool = False


# 逐项收集退出、清理、取消、期限、证据和完整性缺口；eligible仅是暂存资格，commit_authorized仍为False。
def finalization_decision(result: RecordLike, *, checkpoint: RecordLike,
                          context: FinalizationContext) -> StagingDecision:
    rec = checked(result, "se.semantic_result_envelope/1")
    cp = checked(checkpoint, "se.semantic_checkpoint/1")
    row, point = rec.as_dict(), cp.as_dict()
    binding_equal(row["binding"], context.current_attempt_binding)
    binding_equal(point["binding"], context.current_attempt_binding)
    binding_equal(ref_scope(context.job_ref), context.current_attempt_binding)
    from .references import verify_record_ref
    verify_record_ref(row["checkpoint_ref"], point)
    reasons = []
    if context.os_exit_observed is not True or context.worker_exit_code is None:
        reasons.append("execution_unknown")
    elif type(context.worker_exit_code) is not int or context.worker_exit_code != 0:
        reasons.append("worker_failed")
    if not context.cleanup_observation_refs:
        reasons.append("cleanup_unknown")
    for ref in context.cleanup_observation_refs:
        reference(ref)
        binding_equal(ref_scope(ref), context.current_attempt_binding)
    if context.current_cancel_latched or point["cancel_observed"]:
        reasons.append("cancelled")
    if context.deadline_observed or point["deadline_observed"]:
        reasons.append("job_deadline")
    if context.evidence_verified is not True:
        reasons.append("evidence_unverified")
    if row["processing_state"] != "complete" or row["header_ref"] is None or row["stop_reason"] is not None:
        reasons.append("result_not_complete")
    if point["stop_reason"] is not None:
        reasons.append("checkpoint_stopped")
    return StagingDecision(not reasons, tuple(dict.fromkeys(reasons)),
                           (rec.sha256, cp.sha256, digest(reference(context.job_ref))))
